use crate::client::{Connection, ResponseEvidence};
use crate::tds::codec::TokenEnvChange;
use crate::tds::stream::{ReceivedToken, TokenStream};
use crate::{row::ColumnType, Column, Row};
use futures_util::{
    io::{AsyncRead, AsyncWrite},
    ready,
    stream::{BoxStream, Peekable, Stream, StreamExt, TryStreamExt},
};
use std::{
    fmt::Debug,
    pin::Pin,
    sync::{atomic::Ordering, Arc},
    task::{self, Poll},
};

/// A set of `Streams` of [`QueryItem`] values, which can be either result
/// metadata or a row.
///
/// The `QueryStream` needs to be polled empty before sending another query to
/// the [`Client`], failing to do so causes a flush before the next query,
/// slowing it down in an undeterministic way.
///
/// Every stream starts with metadata, describing the structure of the incoming
/// rows, e.g. the columns in the order they are presented in every row.
///
/// If after consuming rows from the stream, another metadata result arrives, it
/// means the stream has multiple results from different queries. This new
/// metadata item will describe the next rows from here forwards.
///
/// If having one set of results in the response, using [`into_row_stream`]
/// might be more convenient to use.
///
/// The struct provides non-streaming APIs with [`into_results`],
/// [`into_first_result`] and [`into_row`].
///
/// # Example
///
/// ```
/// # use tiberius::{Config, QueryItem};
/// # use tokio_util::compat::TokioAsyncWriteCompatExt;
/// # use std::env;
/// # use futures_util::stream::TryStreamExt;
/// # #[tokio::main]
/// # async fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let c_str = env::var("TIBERIUS_TEST_CONNECTION_STRING").unwrap_or(
/// #     "server=tcp:localhost,1433;integratedSecurity=true;TrustServerCertificate=true".to_owned(),
/// # );
/// # let config = Config::from_ado_string(&c_str)?;
/// # let tcp = tokio::net::TcpStream::connect(config.get_addr()).await?;
/// # tcp.set_nodelay(true)?;
/// # let mut client = tiberius::Client::connect(config, tcp.compat_write()).await?;
/// let mut stream = client
///     .query(
///         "SELECT @P1 AS first; SELECT @P2 AS second",
///         &[&1i32, &2i32],
///     )
///     .await?;
///
/// // The stream consists of four items, in the following order:
/// // - Metadata from `SELECT 1`
/// // - The only resulting row from `SELECT 1`
/// // - Metadata from `SELECT 2`
/// // - The only resulting row from `SELECT 2`
/// while let Some(item) = stream.try_next().await? {
///     match item {
///         // our first item is the column data always
///         QueryItem::Metadata(meta) if meta.result_index() == 0 => {
///             // the first result column info can be handled here
///         }
///         // ... and from there on from 0..N rows
///         QueryItem::Row(row) if row.result_index() == 0 => {
///             assert_eq!(Some(1), row.get(0));
///         }
///         // the second result set returns first another metadata item
///         QueryItem::Metadata(meta) => {
///             // .. handling
///         }
///         // ...and, again, we get rows from the second resultset
///         QueryItem::Row(row) => {
///             assert_eq!(Some(2), row.get(0));
///         }
///     }
/// }
/// # Ok(())
/// # }
/// ```
///
/// [`Client`]: struct.Client.html
/// [`into_row_stream`]: struct.QueryStream.html#method.into_row_stream
/// [`into_results`]: struct.QueryStream.html#method.into_results
/// [`into_first_result`]: struct.QueryStream.html#method.into_first_result
/// [`into_row`]: struct.QueryStream.html#method.into_row
pub struct QueryStream<'a> {
    token_stream: Peekable<BoxStream<'a, crate::Result<ReceivedToken>>>,
    columns: Option<Arc<Vec<Column>>>,
    result_set_index: Option<usize>,
    has_done_error: bool,
    response_evidence: Arc<ResponseEvidence>,
    request: QueryRequest,
    exhausted: bool,
    has_open_row_metadata: bool,
    sql_batch_result_gap: SqlBatchResultGap,
    completion: Completion,
}

pub(crate) enum QueryRequest {
    SqlBatch,
    Rpc,
}

#[derive(Default)]
enum SqlBatchResultGap {
    #[default]
    Closed,
    AwaitingReturnStatus,
    ProcedureReturned,
}

#[derive(Default)]
enum Completion {
    #[default]
    Awaiting,
    Unattributable,
    Terminal {
        idle_sql_batch: bool,
        affected_count: Option<u64>,
    },
    Invalid,
}

impl<'a> Debug for QueryStream<'a> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("QueryStream")
            .field(
                "token_stream",
                &"BoxStream<'a, crate::Result<ReceivedToken>>",
            )
            .finish()
    }
}

impl<'a> QueryStream<'a> {
    pub(crate) async fn from_connection<S>(
        connection: &'a mut Connection<S>,
        request: QueryRequest,
    ) -> crate::Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send,
    {
        let response_evidence = connection.observe_response();
        let tokens = TokenStream::new(connection).try_unfold();
        let mut result = Self::new(tokens, response_evidence, request);
        result.forward_to_metadata().await?;
        Ok(result)
    }

    pub(crate) fn new(
        token_stream: BoxStream<'a, crate::Result<ReceivedToken>>,
        response_evidence: Arc<ResponseEvidence>,
        request: QueryRequest,
    ) -> Self {
        Self {
            token_stream: token_stream.peekable(),
            columns: None,
            result_set_index: None,
            has_done_error: false,
            response_evidence,
            request,
            exhausted: false,
            has_open_row_metadata: false,
            sql_batch_result_gap: SqlBatchResultGap::default(),
            completion: Completion::default(),
        }
    }

    /// Whether a consumed DONE, DONEPROC or DONEINPROC indicated a batch error.
    /// Drain the stream to see all completion flags and any detailed server error.
    pub fn has_done_error(&self) -> bool {
        self.has_done_error
    }

    /// Whether a stream polled to its end had well-framed, clean terminal
    /// completion. A terminal DONE or DONEPROC is required. Rows must have
    /// current result metadata, and result data must be visible as [`QueryItem`]s.
    pub fn has_clean_terminal_completion(&self) -> bool {
        self.exhausted
            && !self
                .response_evidence
                .framing_invalid
                .load(Ordering::Relaxed)
            && matches!(self.completion, Completion::Terminal { .. })
    }

    /// Whether the drained SQL batch ended with a clean top-level DONE with
    /// `DONE_INXACT` clear and the connection's final tracked transaction
    /// descriptor was zero. SQL Server does not set `DONE_INXACT`.
    pub fn has_clean_idle_sql_batch_completion(&self) -> bool {
        self.has_clean_terminal_completion()
            && self
                .response_evidence
                .idle_transaction_descriptor
                .load(Ordering::Relaxed)
            && matches!(
                self.completion,
                Completion::Terminal {
                    idle_sql_batch: true,
                    ..
                }
            )
    }

    /// The row count of a drained SQL batch whose only completion token was a
    /// clean top-level DONE with `DONE_COUNT` set. Procedure return tokens make
    /// the count ambiguous. Use statement and result shape to determine what
    /// the count represents.
    pub fn lone_top_level_affected_count(&self) -> Option<u64> {
        match self.completion {
            Completion::Terminal { affected_count, .. } if self.has_clean_terminal_completion() => {
                affected_count
            }
            _ => None,
        }
    }

    fn observe_completion(&mut self, token: &ReceivedToken) {
        use ReceivedToken::*;
        use SqlBatchResultGap::{AwaitingReturnStatus, Closed, ProcedureReturned};

        if matches!(self.completion, Completion::Terminal { .. }) {
            self.completion = Completion::Invalid;
        }
        let done = match token {
            NewResultset(meta) => {
                // A procedure can omit DONEINPROC with SET NOCOUNT ON. A
                // gap in a SQL batch needs RETURNSTATUS and DONEPROC to close.
                if matches!(self.sql_batch_result_gap, ProcedureReturned)
                    || (self.has_open_row_metadata
                        && matches!(self.request, QueryRequest::SqlBatch))
                {
                    self.sql_batch_result_gap = AwaitingReturnStatus;
                }
                self.has_open_row_metadata = !meta.columns.is_empty();
                return;
            }
            ReturnStatus(_) | ReturnValue(_) => {
                if matches!(token, ReturnStatus(_))
                    && matches!(self.sql_batch_result_gap, AwaitingReturnStatus)
                {
                    self.sql_batch_result_gap = ProcedureReturned;
                }
                if matches!(self.completion, Completion::Awaiting) {
                    self.completion = Completion::Unattributable;
                }
                return;
            }
            Row(_) => {
                if matches!(self.sql_batch_result_gap, ProcedureReturned) {
                    self.sql_batch_result_gap = AwaitingReturnStatus;
                }
                // The decoder can reuse cached columns. Proof requires this
                // row to belong to a result described in the current response.
                if !self.has_open_row_metadata {
                    self.completion = Completion::Invalid;
                }
                return;
            }
            // Hidden alternate results, errors and login tokens invalidate proof.
            NewAltResultset(_)
            | AltRow(_)
            | Error(_)
            | LoginAck(_)
            | Sspi(_)
            | FeatureExtAck(_)
            | FedAuthInfo(_)
            | EnvChange(
                TokenEnvChange::PacketSize { .. }
                | TokenEnvChange::Routing { .. }
                | TokenEnvChange::ChangeMirror(_),
            ) => {
                self.completion = Completion::Invalid;
                return;
            }
            Done(done) | DoneInProc(done) | DoneProc(done) => done,
            _ => return,
        };
        self.has_open_row_metadata = false;
        let reports_error = done.reports_error();
        self.has_done_error |= reports_error;
        // QueryStream requests contain either a SQL batch or a single RPC.
        if matches!(self.completion, Completion::Invalid)
            || reports_error
            || done.is_attention()
            || done.has_reserved_status()
            || done.is_rpc_in_batch()
        {
            self.completion = Completion::Invalid;
            return;
        }

        match (std::mem::take(&mut self.sql_batch_result_gap), token) {
            (Closed, _) | (ProcedureReturned, DoneProc(_)) => (),
            (_, DoneInProc(_)) => self.sql_batch_result_gap = AwaitingReturnStatus,
            _ => {
                self.completion = Completion::Invalid;
                return;
            }
        }

        self.completion = if done.has_more() {
            Completion::Unattributable
        } else if done.is_successful_terminal() && !matches!(token, DoneInProc(_)) {
            let top_level_batch =
                matches!(self.request, QueryRequest::SqlBatch) && matches!(token, Done(_));
            let affected_count =
                if top_level_batch && matches!(self.completion, Completion::Awaiting) {
                    done.counted_rows()
                } else {
                    None
                };
            Completion::Terminal {
                idle_sql_batch: top_level_batch && !done.in_transaction(),
                affected_count,
            }
        } else {
            Completion::Invalid
        };
    }

    async fn skip_token(&mut self) -> crate::Result<()> {
        if let Some(token) = self.token_stream.try_next().await? {
            self.observe_completion(&token);
        }
        Ok(())
    }

    /// Moves the stream forward until having result metadata, stream end or an
    /// error.
    pub(crate) async fn forward_to_metadata(&mut self) -> crate::Result<()> {
        loop {
            let item = Pin::new(&mut self.token_stream)
                .peek()
                .await
                .map(|r| r.as_ref().map_err(|e| e.clone()))
                .transpose()?;

            match item {
                Some(ReceivedToken::NewResultset(_)) => break,
                Some(_) => {
                    self.skip_token().await?;
                }
                None => break,
            }
        }

        Ok(())
    }

    /// The list of columns either for the current result set, or for the next
    /// one. If the stream is just created, or if the next item in the stream
    /// contains metadata, the metadata will be taken from the stream. Otherwise
    /// the columns will be returned from the cache and reflect on the current
    /// result set.
    ///
    /// # Example
    ///
    /// ```
    /// # use tiberius::Config;
    /// # use tokio_util::compat::TokioAsyncWriteCompatExt;
    /// # use std::env;
    /// # use futures_util::stream::TryStreamExt;
    /// # #[tokio::main]
    /// # async fn main() -> anyhow::Result<()> {
    /// # let c_str = env::var("TIBERIUS_TEST_CONNECTION_STRING").unwrap_or(
    /// #     "server=tcp:localhost,1433;integratedSecurity=true;TrustServerCertificate=true".to_owned(),
    /// # );
    /// # let config = Config::from_ado_string(&c_str)?;
    /// # let tcp = tokio::net::TcpStream::connect(config.get_addr()).await?;
    /// # tcp.set_nodelay(true)?;
    /// # let mut client = tiberius::Client::connect(config, tcp.compat_write()).await?;
    /// let mut stream = client
    ///     .query(
    ///         "SELECT @P1 AS first; SELECT @P2 AS second",
    ///         &[&1i32, &2i32],
    ///     )
    ///     .await?;
    ///
    /// // Nothing is fetched, the first result set starts.
    /// let cols = stream.columns().await?.unwrap();
    /// assert_eq!("first", cols[0].name());
    ///
    /// // Move over the metadata.
    /// stream.try_next().await?;
    ///
    /// // We're in the first row, seeing the metadata for that set.
    /// let cols = stream.columns().await?.unwrap();
    /// assert_eq!("first", cols[0].name());
    ///
    /// // Move over the only row in the first set.
    /// stream.try_next().await?;
    ///
    /// // End of the first set, getting the metadata by peaking the next item.
    /// let cols = stream.columns().await?.unwrap();
    /// assert_eq!("second", cols[0].name());
    /// # Ok(())
    /// # }
    /// ```
    pub async fn columns(&mut self) -> crate::Result<Option<&[Column]>> {
        use ReceivedToken::*;

        loop {
            let item = Pin::new(&mut self.token_stream)
                .peek()
                .await
                .map(|r| r.as_ref().map_err(|e| e.clone()))
                .transpose()?;

            match item {
                Some(token) => match token {
                    NewResultset(metadata) => {
                        self.columns = Some(Arc::new(metadata.columns().collect()));
                        break;
                    }
                    Row(_) => {
                        break;
                    }
                    _ => {
                        self.skip_token().await?;
                        continue;
                    }
                },
                None => {
                    break;
                }
            }
        }

        Ok(self.columns.as_ref().map(|c| c.as_slice()))
    }

    /// Collects results from all queries in the stream into memory in the order
    /// of querying.
    pub async fn into_results(self) -> crate::Result<Vec<Vec<Row>>> {
        collect_results(self).await
    }

    /// Collects the output of the first query, dropping any further
    /// results.
    pub async fn into_first_result(self) -> crate::Result<Vec<Row>> {
        let mut results = self.into_results().await?.into_iter();
        let rows = results.next().unwrap_or_default();

        Ok(rows)
    }

    /// Collects the first row from the output of the first query, dropping any
    /// further rows.
    pub async fn into_row(self) -> crate::Result<Option<Row>> {
        let mut results = self.into_first_result().await?.into_iter();

        Ok(results.next())
    }

    /// Convert the stream into a stream of rows, skipping metadata items.
    pub fn into_row_stream(self) -> BoxStream<'a, crate::Result<Row>> {
        let s = self.try_filter_map(|item| async {
            match item {
                QueryItem::Row(row) => Ok(Some(row)),
                QueryItem::Metadata(_) => Ok(None),
            }
        });

        Box::pin(s)
    }
}

/// Collect a stream of [`QueryItem`]s into one `Vec<Row>` per result set, in
/// stream order.
///
/// Each result set is delimited by a [`QueryItem::Metadata`] item: a metadata
/// item opens a new (initially empty) result set and every subsequent
/// [`QueryItem::Row`] is appended to it. Nothing is discarded on the assumption
/// that the first item is metadata — if a row were ever to arrive before any
/// metadata it is still captured into a result set rather than silently dropped.
///
/// Behaviour preserved from the original implementation:
/// - an empty stream yields `Ok(vec![])`;
/// - a result set with zero rows still yields an (empty) inner `Vec` in the
///   right position (metadata with no following rows -> one empty result set);
/// - ordering across multiple result sets is preserved.
async fn collect_results<S>(mut stream: S) -> crate::Result<Vec<Vec<Row>>>
where
    S: Stream<Item = crate::Result<QueryItem>> + Unpin,
{
    let mut results: Vec<Vec<Row>> = Vec::new();
    let mut current: Option<Vec<Row>> = None;

    while let Some(item) = stream.try_next().await? {
        match item {
            QueryItem::Metadata(_) => {
                // A new result set begins. Flush the previous one (if any) and
                // open a fresh, empty set so a zero-row result still produces an
                // inner Vec at the correct position.
                if let Some(previous) = current.take() {
                    results.push(previous);
                }
                current = Some(Vec::new());
            }
            QueryItem::Row(row) => {
                // Rows are always preceded by their metadata in a well-formed
                // stream, so `current` is normally `Some`. Be defensive and open
                // a result set on the fly rather than discard a leading row.
                current.get_or_insert_with(Vec::new).push(row);
            }
        }
    }

    if let Some(last) = current.take() {
        results.push(last);
    }

    Ok(results)
}

/// Info about the following stream of rows.
#[derive(Debug, Clone)]
pub struct ResultMetadata {
    pub(crate) columns: Arc<Vec<Column>>,
    pub(crate) result_index: usize,
}

impl ResultMetadata {
    /// Column info. The order is the same as in the following rows.
    pub fn columns(&self) -> &[Column] {
        &self.columns
    }

    /// The number of the result set, an incrementing value starting from zero,
    /// which gives an indication of the position of the result set in the
    /// stream.
    pub fn result_index(&self) -> usize {
        self.result_index
    }
}

/// Resulting data from a query.
#[derive(Debug)]
pub enum QueryItem {
    /// A single row of data.
    Row(Row),
    /// Information of the upcoming row data.
    Metadata(ResultMetadata),
}

impl QueryItem {
    pub(crate) fn metadata(columns: Arc<Vec<Column>>, result_index: usize) -> Self {
        Self::Metadata(ResultMetadata {
            columns,
            result_index,
        })
    }

    /// Returns a reference to the metadata, if the item is of a correct variant.
    pub fn as_metadata(&self) -> Option<&ResultMetadata> {
        match self {
            QueryItem::Row(_) => None,
            QueryItem::Metadata(ref metadata) => Some(metadata),
        }
    }

    /// Returns a reference to the row, if the item is of a correct variant.
    pub fn as_row(&self) -> Option<&Row> {
        match self {
            QueryItem::Row(ref row) => Some(row),
            QueryItem::Metadata(_) => None,
        }
    }

    /// Returns the metadata, if the item is of a correct variant.
    pub fn into_metadata(self) -> Option<ResultMetadata> {
        match self {
            QueryItem::Row(_) => None,
            QueryItem::Metadata(metadata) => Some(metadata),
        }
    }

    /// Returns the row, if the item is of a correct variant.
    pub fn into_row(self) -> Option<Row> {
        match self {
            QueryItem::Row(row) => Some(row),
            QueryItem::Metadata(_) => None,
        }
    }
}

impl<'a> Stream for QueryStream<'a> {
    type Item = crate::Result<QueryItem>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut task::Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();

        loop {
            let token = match ready!(this.token_stream.poll_next_unpin(cx)) {
                Some(Ok(token)) => token,
                Some(Err(error)) => {
                    this.completion = Completion::Invalid;
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    this.exhausted = true;
                    return Poll::Ready(None);
                }
            };
            this.observe_completion(&token);

            return match token {
                ReceivedToken::NewResultset(meta) => {
                    let column_meta = meta
                        .columns
                        .iter()
                        .map(|x| Column {
                            name: x.col_name.to_string(),
                            column_type: ColumnType::from(&x.base.ty),
                        })
                        .collect::<Vec<_>>();

                    let column_meta = Arc::new(column_meta);
                    this.columns = Some(column_meta.clone());

                    this.result_set_index = this.result_set_index.map(|i| i + 1);

                    let query_item =
                        QueryItem::metadata(column_meta, *this.result_set_index.get_or_insert(0));

                    return Poll::Ready(Some(Ok(query_item)));
                }
                ReceivedToken::Row(data) => {
                    let Some(columns) = this.columns.as_ref() else {
                        this.completion = Completion::Invalid;
                        return Poll::Ready(Some(Err(crate::Error::Protocol(
                            "ROW token arrived before any column metadata".into(),
                        ))));
                    };
                    let columns = columns.clone();
                    let result_index = this.result_set_index.unwrap_or(0);

                    let row = Row {
                        columns,
                        data,
                        result_index,
                    };

                    Poll::Ready(Some(Ok(QueryItem::Row(row))))
                }
                _ => continue,
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::ColumnType;
    use crate::tds::codec::TokenRow;
    use crate::Column;
    use futures_util::stream;

    fn columns() -> Arc<Vec<Column>> {
        Arc::new(vec![Column::new("c".to_string(), ColumnType::Int4)])
    }

    fn meta(cols: &Arc<Vec<Column>>, result_index: usize) -> QueryItem {
        QueryItem::metadata(cols.clone(), result_index)
    }

    fn row(cols: &Arc<Vec<Column>>, result_index: usize) -> QueryItem {
        QueryItem::Row(Row {
            columns: cols.clone(),
            data: TokenRow::new(),
            result_index,
        })
    }

    async fn collect(items: Vec<QueryItem>) -> Vec<Vec<Row>> {
        let stream = stream::iter(items.into_iter().map(Ok::<_, crate::error::Error>));
        collect_results(stream).await.expect("collect_results")
    }

    #[tokio::test]
    async fn empty_stream_yields_no_result_sets() {
        assert!(collect(vec![]).await.is_empty());
    }

    #[tokio::test]
    async fn metadata_without_rows_yields_one_empty_result_set() {
        let cols = columns();
        let results = collect(vec![meta(&cols, 0)]).await;
        assert_eq!(results.len(), 1);
        assert!(results[0].is_empty());
    }

    #[tokio::test]
    async fn multiple_empty_result_sets_are_preserved() {
        let cols = columns();
        let results = collect(vec![meta(&cols, 0), meta(&cols, 1)]).await;
        assert_eq!(results.len(), 2);
        assert!(results[0].is_empty());
        assert!(results[1].is_empty());
    }

    #[tokio::test]
    async fn rows_are_grouped_by_result_set_in_order() {
        let cols = columns();
        let results = collect(vec![
            meta(&cols, 0),
            row(&cols, 0),
            row(&cols, 0),
            meta(&cols, 1),
            row(&cols, 1),
        ])
        .await;

        assert_eq!(results.len(), 2);
        assert_eq!(results[0].len(), 2);
        assert_eq!(results[1].len(), 1);
    }

    #[tokio::test]
    async fn leading_row_is_not_discarded() {
        // The old implementation consumed and threw away the first stream item,
        // assuming it was metadata. If a row led, it was silently lost. The
        // robust implementation keeps every row: a stream of two leading rows
        // must produce one result set containing BOTH rows (the old logic would
        // have produced a single-row set).
        let cols = columns();
        let results = collect(vec![row(&cols, 0), row(&cols, 0)]).await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].len(), 2);
    }

    #[tokio::test]
    async fn single_metadata_with_rows_yields_one_result_set_of_n_rows() {
        // One metadata item followed by N rows must collapse into exactly one
        // result set holding all N rows.
        let cols = columns();
        let results = collect(vec![
            meta(&cols, 0),
            row(&cols, 0),
            row(&cols, 0),
            row(&cols, 0),
        ])
        .await;
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].len(), 3);
    }

    #[tokio::test]
    async fn collect_propagates_errors() {
        // An error partway through the stream must surface rather than be
        // silently swallowed by the collection loop.
        let cols = columns();
        let items = vec![
            Ok(meta(&cols, 0)),
            Ok(row(&cols, 0)),
            Err(crate::Error::Protocol("boom".into())),
        ];
        let stream = stream::iter(items);
        let err = collect_results(stream).await.expect_err("expected error");
        assert!(matches!(err, crate::Error::Protocol(_)));
    }

    // --- QueryItem accessor helpers -------------------------------------

    #[test]
    fn query_item_accessors_on_metadata() {
        let cols = columns();
        let item = meta(&cols, 7);

        assert!(item.as_metadata().is_some());
        assert!(item.as_row().is_none());
        assert_eq!(item.as_metadata().unwrap().result_index(), 7);

        let md = item.into_metadata().expect("metadata");
        assert_eq!(md.result_index(), 7);
        assert_eq!(md.columns().len(), 1);
    }

    #[test]
    fn query_item_accessors_on_row() {
        let cols = columns();
        let item = row(&cols, 3);

        assert!(item.as_row().is_some());
        assert!(item.as_metadata().is_none());
        assert_eq!(item.as_row().unwrap().result_index, 3);

        let r = item.into_row().expect("row");
        assert_eq!(r.result_index, 3);
    }

    #[test]
    fn query_item_into_wrong_variant_is_none() {
        let cols = columns();
        assert!(meta(&cols, 0).into_row().is_none());
        assert!(row(&cols, 0).into_metadata().is_none());
    }

    // --- Full QueryStream state machine (poll_next + into_* helpers) -----
    //
    // These build a `QueryStream` from an in-memory stream of `ReceivedToken`s
    // (no server), exercising `poll_next` (result-set indexing, the
    // ROW-before-metadata guard) and the `into_results`/`into_first_result`/
    // `into_row`/`into_row_stream` helpers end to end.

    use crate::tds::codec::{
        BaseMetaDataColumn, FixedLenType, MetaDataColumn, TokenColMetaData, TypeInfo,
    };
    use crate::tds::stream::ReceivedToken;
    use futures_util::stream::{StreamExt, TryStreamExt};
    use std::borrow::Cow;

    fn token_meta(name: &'static str) -> ReceivedToken {
        let col = MetaDataColumn {
            base: BaseMetaDataColumn {
                flags: enumflags2::BitFlags::empty(),
                ty: TypeInfo::FixedLen(FixedLenType::Int4),
                table_name: None,
            },
            col_name: Cow::Borrowed(name),
        };
        ReceivedToken::NewResultset(Arc::new(TokenColMetaData { columns: vec![col] }))
    }

    fn token_row() -> ReceivedToken {
        ReceivedToken::Row(TokenRow::new())
    }

    fn query_stream(tokens: Vec<ReceivedToken>) -> QueryStream<'static> {
        let s = stream::iter(tokens.into_iter().map(Ok::<_, crate::Error>));
        scripted_query(s.boxed())
    }

    fn scripted_query(
        tokens: BoxStream<'static, crate::Result<ReceivedToken>>,
    ) -> QueryStream<'static> {
        let evidence = Arc::new(ResponseEvidence::default());
        evidence
            .idle_transaction_descriptor
            .store(true, Ordering::Relaxed);
        QueryStream::new(tokens, evidence, QueryRequest::SqlBatch)
    }

    async fn done(status: u16, count: u64) -> crate::tds::codec::TokenDone {
        use crate::sql_read_bytes::test_utils::IntoSqlReadBytes;
        use bytes::{BufMut, BytesMut};

        let mut bytes = BytesMut::new();
        bytes.put_u16_le(status);
        bytes.put_u16_le(0);
        bytes.put_u64_le(count);
        crate::tds::codec::TokenDone::decode(&mut bytes.into_sql_read_bytes())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn completion_observes_prefetched_and_polled_counts() {
        use ReceivedToken::Done;

        for (status, count, idle) in [
            (0x10, Some(0), true),
            (0x00, None, true),
            (0x14, Some(0), false),
        ] {
            for prefetch in [false, true] {
                // The row-count field contains zero in all these responses.
                let mut stream = query_stream(vec![Done(done(status, 0).await)]);
                assert!(!stream.has_clean_terminal_completion());
                assert!(!stream.has_clean_idle_sql_batch_completion());
                assert_eq!(stream.lone_top_level_affected_count(), None);
                if prefetch {
                    stream.forward_to_metadata().await.unwrap();
                    assert!(!stream.has_clean_terminal_completion());
                    assert_eq!(stream.lone_top_level_affected_count(), None);
                }
                assert!(stream.try_next().await.unwrap().is_none());
                assert!(
                    stream.has_clean_terminal_completion(),
                    "status {status:#x}, prefetch {prefetch}"
                );
                assert_eq!(stream.has_clean_idle_sql_batch_completion(), idle);
                assert_eq!(stream.lone_top_level_affected_count(), count);
            }
        }
    }

    #[tokio::test]
    async fn completion_rejects_ambiguous_counts() {
        use ReceivedToken::{Done, DoneInProc, DoneProc};

        let cases = [
            (
                vec![Done(done(0x01, 0).await), Done(done(0x10, 7).await)],
                true,
                true,
            ),
            (
                vec![DoneInProc(done(0x11, 6).await), Done(done(0x10, 7).await)],
                true,
                true,
            ),
            (vec![DoneProc(done(0x10, 7).await)], true, false),
            (vec![DoneInProc(done(0x10, 7).await)], false, false),
        ];
        for (tokens, clean, idle) in cases {
            let mut stream = query_stream(tokens);
            assert!(stream.try_next().await.unwrap().is_none());
            assert_eq!(stream.has_clean_terminal_completion(), clean);
            assert_eq!(stream.has_clean_idle_sql_batch_completion(), idle);
            assert_eq!(stream.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn completion_cannot_recover_from_unclean_done_or_trailing_data() {
        use ReceivedToken::{Done, ReturnStatus};

        for status in [0x03, 0x101, 0x21, 0x09, 0x201] {
            let mut stream =
                query_stream(vec![Done(done(status, 0).await), Done(done(0x10, 7).await)]);
            assert!(stream.try_next().await.unwrap().is_none());
            assert_eq!(stream.has_done_error(), status == 0x03 || status == 0x101);
            assert!(
                !stream.has_clean_terminal_completion(),
                "status {status:#x}"
            );
            assert_eq!(stream.lone_top_level_affected_count(), None);
        }
        for tokens in [
            vec![],
            vec![Done(done(0x11, 5).await)],
            vec![Done(done(0x18, 5).await)],
            vec![Done(done(0x90, 5).await)],
            vec![Done(done(0x10, 5).await), ReturnStatus(0)],
            vec![Done(done(0x10, 5).await), Done(done(0x10, 7).await)],
            vec![
                Done(done(0x10, 5).await),
                token_meta("trailing"),
                token_row(),
            ],
        ] {
            let mut stream = query_stream(tokens);
            while stream.try_next().await.unwrap().is_some() {}
            assert!(!stream.has_clean_terminal_completion());
            assert!(!stream.has_clean_idle_sql_batch_completion());
            assert_eq!(stream.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn completion_cannot_recover_from_an_error_token() {
        let error = crate::tds::codec::TokenError {
            code: 1205,
            state: 1,
            class: 13,
            message: "deadlock".to_owned(),
            server: String::new(),
            procedure: String::new(),
            line: 1,
        };
        let mut stream = query_stream(vec![
            ReceivedToken::Error(error),
            ReceivedToken::Done(done(0x10, 7).await),
        ]);
        assert!(stream.try_next().await.unwrap().is_none());
        assert!(!stream.has_clean_terminal_completion());
        assert!(!stream.has_done_error());
    }

    #[tokio::test]
    async fn completion_cannot_recover_from_a_stream_error() {
        let tokens = stream::iter([
            Ok(ReceivedToken::Done(done(0x10, 7).await)),
            Err(crate::Error::Protocol("scripted decode error".into())),
        ]);
        let mut stream = scripted_query(tokens.boxed());
        assert!(stream.try_next().await.is_err());
        assert!(stream.try_next().await.unwrap().is_none());
        assert!(!stream.has_clean_terminal_completion());
        assert_eq!(stream.lone_top_level_affected_count(), None);
    }

    #[tokio::test]
    async fn query_stream_into_results_groups_and_indexes_result_sets() {
        let stream = query_stream(vec![
            token_meta("first"),
            token_row(),
            token_row(),
            token_meta("second"),
            token_row(),
        ]);

        let results = stream.into_results().await.expect("into_results");
        assert_eq!(results.len(), 2);
        assert_eq!(results[0].len(), 2);
        assert_eq!(results[1].len(), 1);

        // result_index must increment across result sets.
        assert!(results[0].iter().all(|r| r.result_index == 0));
        assert!(results[1].iter().all(|r| r.result_index == 1));
    }

    #[tokio::test]
    async fn query_stream_empty_yields_no_results() {
        let results = query_stream(vec![]).into_results().await.expect("empty");
        assert!(results.is_empty());
    }

    #[tokio::test]
    async fn query_stream_metadata_only_yields_one_empty_result_set() {
        let results = query_stream(vec![token_meta("first")])
            .into_results()
            .await
            .expect("metadata only");
        assert_eq!(results.len(), 1);
        assert!(results[0].is_empty());
    }

    #[tokio::test]
    async fn query_stream_row_before_metadata_is_protocol_error() {
        // The rewritten poll_next must reject a ROW token that arrives before
        // any column metadata rather than panic or silently drop it.
        let err = query_stream(vec![token_row()])
            .into_results()
            .await
            .expect_err("expected protocol error");
        assert!(matches!(err, crate::Error::Protocol(_)));
    }

    #[tokio::test]
    async fn query_stream_into_first_result_and_into_row() {
        let first = query_stream(vec![
            token_meta("first"),
            token_row(),
            token_row(),
            token_meta("second"),
            token_row(),
        ])
        .into_first_result()
        .await
        .expect("into_first_result");
        assert_eq!(first.len(), 2);

        let one = query_stream(vec![token_meta("first"), token_row(), token_row()])
            .into_row()
            .await
            .expect("into_row");
        assert!(one.is_some());

        let none = query_stream(vec![token_meta("first")])
            .into_row()
            .await
            .expect("into_row empty");
        assert!(none.is_none());
    }

    #[tokio::test]
    async fn query_stream_into_row_stream_skips_metadata() {
        let rows: Vec<Row> = query_stream(vec![
            token_meta("first"),
            token_row(),
            token_meta("second"),
            token_row(),
            token_row(),
        ])
        .into_row_stream()
        .try_collect()
        .await
        .expect("into_row_stream");
        assert_eq!(rows.len(), 3);
    }
}
