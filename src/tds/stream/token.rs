use crate::tds::codec::TokenSspi;
use crate::{
    client::Connection,
    tds::codec::{
        ColumnData, FixedLenType, TokenAltMetaData, TokenAltRow, TokenColInfo, TokenColMetaData,
        TokenDone, TokenEnvChange, TokenError, TokenFeatureExtAck, TokenFedAuthInfo, TokenInfo,
        TokenLoginAck, TokenOrder, TokenReturnValue, TokenRow, TokenSessionState, TokenTabName,
        TypeInfo, VarLenType,
    },
    Error, SqlReadBytes, TokenType,
};
use futures_util::{
    io::{AsyncRead, AsyncWrite},
    stream::{BoxStream, Stream, StreamExt, TryStreamExt},
};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use std::{convert::TryFrom, sync::Arc};
use tracing::{event, Level};

/// Wraps a token stream so each server round-trip is bounded by a deadline.
///
/// The timer only runs while an item is *in flight* — i.e. while the inner
/// stream is `Pending` waiting on the server — and is reset the moment a token
/// is delivered. A slow consumer (which simply stops polling between items)
/// therefore never trips it; only a stalled server does. This backs
/// [`Config::command_timeout`](crate::Config::command_timeout), whose rustdoc
/// documents the exact semantics.
struct RoundTripTimeout<'a> {
    inner: BoxStream<'a, crate::Result<ReceivedToken>>,
    /// `None` disables the bound entirely (unbounded reads).
    timeout: Option<Duration>,
    /// The deadline for the token currently being awaited. Created lazily when
    /// the inner stream first parks on the server and cleared on every delivery,
    /// so it measures per-round-trip stall rather than consumer pace.
    delay: Option<futures_timer::Delay>,
    /// Shared with the owning [`Connection`], which flips it when this deadline
    /// fires so the now-desynced connection is rejected on any subsequent use
    /// (its `flush_stream` would otherwise block forever on the still-pending
    /// previous response). `None` in the combinator's own unit tests, which run
    /// without a connection.
    ///
    /// [`Connection`]: crate::client::Connection
    poison: Option<Arc<AtomicBool>>,
}

impl<'a> RoundTripTimeout<'a> {
    fn new(
        timeout: Option<Duration>,
        poison: Option<Arc<AtomicBool>>,
        inner: BoxStream<'a, crate::Result<ReceivedToken>>,
    ) -> Self {
        Self {
            inner,
            timeout,
            delay: None,
            poison,
        }
    }
}

impl Stream for RoundTripTimeout<'_> {
    type Item = crate::Result<ReceivedToken>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
        // Both `inner` (a `BoxStream`) and `Delay` are `Unpin`, so they can be
        // polled through `&mut` without structural pin projection.
        let this = self.get_mut();

        match this.inner.poll_next_unpin(cx) {
            // A token arrived (or the stream ended / errored): reset the deadline
            // so the next round-trip is timed afresh.
            Poll::Ready(item) => {
                this.delay = None;
                Poll::Ready(item)
            }
            Poll::Pending => {
                let Some(timeout) = this.timeout else {
                    // Unbounded: never start a timer.
                    return Poll::Pending;
                };

                let delay = this
                    .delay
                    .get_or_insert_with(|| futures_timer::Delay::new(timeout));

                match Pin::new(delay).poll(cx) {
                    Poll::Ready(()) => {
                        // Clear the fired timer and mark the connection desynced:
                        // the tail of this response is still unread on the wire,
                        // so it must not be reused. Flipping the shared flag makes
                        // `Connection::ensure_not_poisoned` reject the next use
                        // (fast, deterministic) instead of `flush_stream` blocking
                        // forever on the still-pending previous response.
                        this.delay = None;
                        if let Some(poison) = &this.poison {
                            poison.store(true, Ordering::Release);
                        }
                        Poll::Ready(Some(Err(crate::Error::Io {
                            kind: std::io::ErrorKind::TimedOut,
                            message: format!(
                                "the server did not send the next part of the command result \
                                 within {timeout:?} (it may have stalled, or be responding too \
                                 slowly for the configured bound); the connection is now out of \
                                 sync and must be dropped. Adjust the bound with \
                                 `Config::command_timeout`, or pass `None` to wait indefinitely."
                            ),
                        })))
                    }
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

#[derive(Debug)]
pub enum ReceivedToken {
    NewResultset(Arc<TokenColMetaData<'static>>),
    // The ALTMETADATA is stashed in the connection context on decode (see
    // `get_alt_col_metadata`); this payload copy is not otherwise read.
    #[allow(dead_code)]
    NewAltResultset(Arc<TokenAltMetaData<'static>>),
    Row(TokenRow<'static>),
    // COMPUTE-clause rows are decoded and traced but not surfaced through the
    // public result API. TODO(surface): expose ALTROW data to callers.
    #[allow(dead_code)]
    AltRow(TokenAltRow<'static>),
    Done(TokenDone),
    DoneInProc(TokenDone),
    DoneProc(TokenDone),
    ReturnStatus(u32),
    ReturnValue(TokenReturnValue),
    // Parsed and traced but not yet surfaced through the public result API.
    // TODO(surface): expose ordering metadata to callers.
    #[allow(dead_code)]
    Order(TokenOrder),
    // TODO(surface): expose browse-mode column info to callers.
    #[allow(dead_code)]
    ColInfo(TokenColInfo),
    // TODO(surface): expose browse-mode table names to callers.
    #[allow(dead_code)]
    TabName(TokenTabName),
    EnvChange(TokenEnvChange),
    // Informational messages are logged at DEBUG on decode; the payload is not
    // otherwise consumed. TODO(surface): expose INFO messages to callers.
    #[allow(dead_code)]
    Info(TokenInfo),
    // Consumed for its `tds_version` during login (see `get_login_ack`); the
    // remaining fields are retained for debugging but not otherwise read.
    #[allow(dead_code)]
    LoginAck(TokenLoginAck),
    // Consumed by `flush_sspi`, which is only compiled with an integrated-auth
    // backend; without one the payload is decoded but never read.
    #[cfg_attr(
        not(any(windows, feature = "integrated-auth-gssapi", feature = "sspi-rs")),
        allow(dead_code)
    )]
    Sspi(TokenSspi),
    // TODO(surface): act on negotiated feature acknowledgements.
    #[allow(dead_code)]
    FeatureExtAck(TokenFeatureExtAck),
    // Connection-resiliency state; parsed but recovery is not yet implemented.
    #[allow(dead_code)]
    SessionState(TokenSessionState),
    // Federated-auth info; parsed for the AAD flow but not read from this enum.
    #[allow(dead_code)]
    FedAuthInfo(TokenFedAuthInfo),
    Error(TokenError),
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadMode {
    Response,
    Attention,
    TransactionState,
}

pub(crate) struct TokenStream<'a, S: AsyncRead + AsyncWrite + Unpin + Send> {
    conn: &'a mut Connection<S>,
    last_error: Option<Error>,
}

impl<'a, S> TokenStream<'a, S>
where
    S: AsyncRead + AsyncWrite + Unpin + Send,
{
    pub(crate) fn new(conn: &'a mut Connection<S>) -> Self {
        Self {
            conn,
            last_error: None,
        }
    }

    pub(crate) async fn flush_done(self) -> crate::Result<TokenDone> {
        let mut stream = self.try_unfold();
        let mut last_error = None;
        let mut routing = None;

        loop {
            match stream.try_next().await? {
                Some(ReceivedToken::Error(error)) => {
                    if last_error.is_none() {
                        last_error = Some(error);
                    }
                }
                Some(ReceivedToken::Done(token)) => match (last_error, routing) {
                    (Some(error), _) => return Err(Error::Server(error)),
                    (_, Some(routing)) => return Err(routing),
                    (_, _) => return Ok(token),
                },
                Some(ReceivedToken::EnvChange(TokenEnvChange::Routing { host, port })) => {
                    routing = Some(Error::Routing { host, port });
                }
                Some(_) => (),
                None => return Err(crate::Error::Protocol("Never got DONE token.".into())),
            }
        }
    }

    /// Drain the token stream after a client Attention signal has been sent,
    /// discarding every remaining token of the cancelled request until the
    /// acknowledging DONE token (with the `DONE_ATTN` status bit set) is
    /// received, per MS-TDS section 2.2.1.6. Returns that DONE token so the
    /// connection is left clean and ready for reuse.
    pub(crate) async fn flush_done_attention(self) -> crate::Result<TokenDone> {
        // The acknowledgement can arrive in a later message than the cancelled response.
        let mut stream = self.unfold(ReadMode::Attention);

        loop {
            match stream.try_next().await? {
                Some(ReceivedToken::Done(token))
                | Some(ReceivedToken::DoneProc(token))
                | Some(ReceivedToken::DoneInProc(token))
                    if token.is_attention() =>
                {
                    if token.has_more() {
                        return Err(Error::Protocol(
                            "Attention acknowledgement indicates more results".into(),
                        ));
                    }
                    return Ok(token);
                }
                Some(_) => (),
                None => {
                    return Err(crate::Error::Protocol(
                        "Never got a DONE token acknowledging the Attention signal.".into(),
                    ))
                }
            }
        }
    }

    pub(crate) async fn read_transaction_state(self) -> crate::Result<i32> {
        enum Expect {
            Metadata,
            Row,
            Done(i32),
        }

        let invalid = || Error::Protocol("invalid transaction state response".into());
        let mut stream = self.unfold(ReadMode::TransactionState);
        let mut expect = Expect::Metadata;

        while let Some(token) = stream.try_next().await? {
            expect = match (expect, token) {
                (
                    expect,
                    ReceivedToken::Info(_)
                    | ReceivedToken::EnvChange(_)
                    | ReceivedToken::SessionState(_),
                ) => expect,
                (Expect::Metadata, ReceivedToken::NewResultset(meta)) => {
                    let [column] = meta.columns.as_slice() else {
                        return Err(invalid());
                    };
                    match &column.base.ty {
                        TypeInfo::FixedLen(FixedLenType::Int4) => Expect::Row,
                        TypeInfo::VarLenSized(info)
                            if info.r#type() == VarLenType::Intn && info.len() == 4 =>
                        {
                            Expect::Row
                        }
                        _ => return Err(invalid()),
                    }
                }
                (Expect::Row, ReceivedToken::Row(row)) => match row.get(0) {
                    Some(ColumnData::I32(Some(value @ -1..=1))) if row.len() == 1 => {
                        Expect::Done(*value)
                    }
                    _ => return Err(invalid()),
                },
                (Expect::Done(value), ReceivedToken::Done(done))
                    if done.is_successful_terminal() =>
                {
                    if stream.try_next().await?.is_none() {
                        return Ok(value);
                    }
                    return Err(invalid());
                }
                (_, ReceivedToken::Error(error)) => return Err(Error::Server(error)),
                _ => return Err(invalid()),
            };
        }

        Err(invalid())
    }

    #[cfg(any(windows, feature = "integrated-auth-gssapi", feature = "sspi-rs"))]
    pub(crate) async fn flush_sspi(self) -> crate::Result<TokenSspi> {
        let mut stream = self.try_unfold();
        let mut last_error = None;

        loop {
            match stream.try_next().await? {
                Some(ReceivedToken::Error(error)) => {
                    if last_error.is_none() {
                        last_error = Some(error);
                    }
                }
                Some(ReceivedToken::Sspi(token)) => return Ok(token),
                Some(_) => (),
                None => match last_error {
                    Some(err) => return Err(crate::Error::Server(err)),
                    None => return Err(crate::Error::Protocol("Never got SSPI token.".into())),
                },
            }
        }
    }

    async fn get_col_metadata(&mut self) -> crate::Result<ReceivedToken> {
        let meta = Arc::new(TokenColMetaData::decode(self.conn).await?);
        self.conn.context_mut().set_last_meta(meta.clone());

        event!(Level::TRACE, ?meta);

        Ok(ReceivedToken::NewResultset(meta))
    }

    async fn get_alt_col_metadata(&mut self) -> crate::Result<ReceivedToken> {
        let meta = Arc::new(TokenAltMetaData::decode(self.conn).await?);
        self.conn.context_mut().set_alt_meta(meta.clone());

        event!(Level::TRACE, ?meta);

        Ok(ReceivedToken::NewAltResultset(meta))
    }

    async fn get_alt_row(&mut self) -> crate::Result<ReceivedToken> {
        // The id is read first so the matching ALTMETADATA can be looked up
        // before the column values are parsed.
        let id = self.conn.read_u16_le().await?;

        let meta = self.conn.context().alt_meta(id).ok_or_else(|| {
            Error::Protocol(format!("ALTROW for unknown compute id {}", id).into())
        })?;

        let row = TokenAltRow::decode(self.conn, id, &meta).await?;

        event!(Level::TRACE, message = ?row);
        Ok(ReceivedToken::AltRow(row))
    }

    async fn get_row(&mut self) -> crate::Result<ReceivedToken> {
        let return_value = TokenRow::decode(self.conn).await?;

        event!(Level::TRACE, message = ?return_value);
        Ok(ReceivedToken::Row(return_value))
    }

    async fn get_nbc_row(&mut self) -> crate::Result<ReceivedToken> {
        let return_value = TokenRow::decode_nbc(self.conn).await?;

        event!(Level::TRACE, message = ?return_value);
        Ok(ReceivedToken::Row(return_value))
    }

    async fn get_return_value(&mut self) -> crate::Result<ReceivedToken> {
        let return_value = TokenReturnValue::decode(self.conn).await?;
        event!(Level::TRACE, message = ?return_value);
        Ok(ReceivedToken::ReturnValue(return_value))
    }

    async fn get_return_status(&mut self) -> crate::Result<ReceivedToken> {
        let status = self.conn.read_u32_le().await?;
        Ok(ReceivedToken::ReturnStatus(status))
    }

    async fn get_error(&mut self) -> crate::Result<ReceivedToken> {
        let err = TokenError::decode(self.conn).await?;

        if self.last_error.is_none() {
            self.last_error = Some(Error::Server(err.clone()));
        }

        event!(Level::ERROR, message = %err.message, code = err.code);
        Ok(ReceivedToken::Error(err))
    }

    async fn get_order(&mut self) -> crate::Result<ReceivedToken> {
        let order = TokenOrder::decode(self.conn).await?;
        event!(Level::TRACE, message = ?order);
        Ok(ReceivedToken::Order(order))
    }

    async fn get_col_info(&mut self) -> crate::Result<ReceivedToken> {
        let col_info = TokenColInfo::decode(self.conn).await?;
        event!(Level::TRACE, message = ?col_info);
        Ok(ReceivedToken::ColInfo(col_info))
    }

    async fn get_tab_name(&mut self) -> crate::Result<ReceivedToken> {
        let tab_name = TokenTabName::decode(self.conn).await?;
        event!(Level::TRACE, message = ?tab_name);
        Ok(ReceivedToken::TabName(tab_name))
    }

    async fn get_done_value(&mut self) -> crate::Result<ReceivedToken> {
        let done = TokenDone::decode(self.conn).await?;
        event!(Level::TRACE, "{}", done);
        Ok(ReceivedToken::Done(done))
    }

    async fn get_done_proc_value(&mut self) -> crate::Result<ReceivedToken> {
        let done = TokenDone::decode(self.conn).await?;
        event!(Level::TRACE, "{}", done);
        Ok(ReceivedToken::DoneProc(done))
    }

    async fn get_done_in_proc_value(&mut self) -> crate::Result<ReceivedToken> {
        let done = TokenDone::decode(self.conn).await?;
        event!(Level::TRACE, "{}", done);
        Ok(ReceivedToken::DoneInProc(done))
    }

    async fn get_env_change(&mut self) -> crate::Result<ReceivedToken> {
        let change = TokenEnvChange::decode(self.conn).await?;

        match change {
            TokenEnvChange::PacketSize { new: new_size, .. } => {
                // MS-TDS: a negotiated packet size must be within 512..=32767.
                // Reject an out-of-range value from the server: the subsequent
                // `packet_size - HEADER_BYTES` in the send paths would otherwise
                // underflow (debug panic) or, for a value of exactly 8, produce
                // a zero chunk size and spin `split_to(0)` forever.
                if !(512..=32767).contains(&new_size) {
                    return Err(crate::Error::Protocol(
                        format!("server requested an invalid packet size of {new_size}").into(),
                    ));
                }
                self.conn.context_mut().set_packet_size(new_size);
            }
            TokenEnvChange::BeginTransaction(desc) => {
                self.conn.context_mut().set_transaction_descriptor(desc);
            }
            TokenEnvChange::CommitTransaction
            | TokenEnvChange::RollbackTransaction
            | TokenEnvChange::DefectTransaction => {
                self.conn.context_mut().set_transaction_descriptor([0; 8]);
            }
            _ => (),
        }

        event!(Level::DEBUG, "{}", change);

        Ok(ReceivedToken::EnvChange(change))
    }

    async fn get_info(&mut self) -> crate::Result<ReceivedToken> {
        let info = TokenInfo::decode(self.conn).await?;
        event!(Level::DEBUG, "{}", info.message);
        Ok(ReceivedToken::Info(info))
    }

    async fn get_login_ack(&mut self) -> crate::Result<ReceivedToken> {
        let ack = TokenLoginAck::decode(self.conn).await?;
        event!(Level::DEBUG, "{} version {}", ack.prog_name, ack.version);

        // Record the TDS version the server negotiated so version-dependent
        // decoders (DONE rowcount width, ERROR/INFO LineNumber width) use the
        // correct layout instead of the hardcoded default. For a modern server
        // (TDS 7.2+) this resolves to the same widths as the default, so there
        // is no behavior change; it only corrects decoding against pre-2005
        // servers that negotiate an earlier TDS version.
        self.conn.context_mut().set_version(ack.tds_version);

        Ok(ReceivedToken::LoginAck(ack))
    }

    async fn get_feature_ext_ack(&mut self) -> crate::Result<ReceivedToken> {
        let ack = TokenFeatureExtAck::decode(self.conn).await?;
        event!(
            Level::DEBUG,
            "FeatureExtAck with {} features",
            ack.features.len()
        );
        Ok(ReceivedToken::FeatureExtAck(ack))
    }

    async fn get_session_state(&mut self) -> crate::Result<ReceivedToken> {
        let state = TokenSessionState::decode(self.conn).await?;
        event!(
            Level::TRACE,
            "SessionState seq_no={} recoverable={} states={}",
            state.seq_no,
            state.is_recoverable(),
            state.states.len()
        );
        Ok(ReceivedToken::SessionState(state))
    }

    async fn get_fed_auth_info(&mut self) -> crate::Result<ReceivedToken> {
        let info = TokenFedAuthInfo::decode(self.conn).await?;
        event!(Level::TRACE, message = ?info);
        Ok(ReceivedToken::FedAuthInfo(info))
    }

    async fn get_sspi(&mut self) -> crate::Result<ReceivedToken> {
        let sspi = TokenSspi::decode_async(self.conn).await?;
        event!(Level::TRACE, "SSPI response");
        Ok(ReceivedToken::Sspi(sspi))
    }

    pub fn try_unfold(self) -> BoxStream<'a, crate::Result<ReceivedToken>> {
        self.unfold(ReadMode::Response)
    }

    fn unfold(self, mode: ReadMode) -> BoxStream<'a, crate::Result<ReceivedToken>> {
        // Read the per-response command timeout before `self` is moved into the
        // unfold closure. Every command result-read path funnels through here
        // (query/execute/simple_query result streams, the bulk-insert server
        // acknowledgement and column-metadata), so bounding each round-trip once
        // at this choke point covers them all.
        let command_timeout = self.conn.context().command_timeout();
        // Shared handle so the timeout, when it fires, can mark the underlying
        // connection desynced (it is moved into the unfold closure below and is
        // otherwise unreachable from `RoundTripTimeout`).
        let poison = self.conn.command_desync_flag();

        let stream = futures_util::stream::try_unfold(self, move |mut this| async move {
            let ty_byte = match mode {
                ReadMode::Response if this.conn.is_eof() => {
                    this.conn.observe_response_end();
                    None
                }
                ReadMode::Response => Some(this.conn.read_u8().await?),
                _ => {
                    this.conn
                        .read_strict_token_type(mode != ReadMode::Attention)
                        .await?
                }
            };

            let Some(ty_byte) = ty_byte else {
                return match this.last_error {
                    None => Ok(None),
                    Some(error) => Err(error),
                };
            };

            this.conn.begin_token();
            let ty = TokenType::try_from(ty_byte)
                .map_err(|_| Error::Protocol(format!("invalid token type {:x}", ty_byte).into()))?;

            let token = match ty {
                TokenType::ReturnStatus => this.get_return_status().await?,
                TokenType::ColMetaData => this.get_col_metadata().await?,
                TokenType::AltMetaData => this.get_alt_col_metadata().await?,
                TokenType::Row => this.get_row().await?,
                TokenType::AltRow => this.get_alt_row().await?,
                TokenType::NbcRow => this.get_nbc_row().await?,
                TokenType::Done => this.get_done_value().await?,
                TokenType::DoneProc => this.get_done_proc_value().await?,
                TokenType::DoneInProc => this.get_done_in_proc_value().await?,
                TokenType::ReturnValue => this.get_return_value().await?,
                TokenType::Error => this.get_error().await?,
                TokenType::Order => this.get_order().await?,
                TokenType::ColInfo => this.get_col_info().await?,
                TokenType::TabName => this.get_tab_name().await?,
                TokenType::EnvChange => this.get_env_change().await?,
                TokenType::Info => this.get_info().await?,
                TokenType::LoginAck => this.get_login_ack().await?,
                TokenType::Sspi => this.get_sspi().await?,
                TokenType::SessionState => this.get_session_state().await?,
                TokenType::FedAuthInfo => this.get_fed_auth_info().await?,
                TokenType::FeatureExtAck => this.get_feature_ext_ack().await?,
                // NOTE: every `TokenType` variant is handled above. This match
                // is intentionally exhaustive (no wildcard arm) so that adding a
                // new `TokenType` fails to compile until a handler is wired up,
                // rather than silently falling through. Unknown token *bytes*
                // are already rejected by the `TokenType::try_from` above.
            };

            this.conn.finish_token();

            if mode == ReadMode::Attention
                && matches!(
                    &token,
                    ReceivedToken::Done(done)
                    | ReceivedToken::DoneProc(done)
                    | ReceivedToken::DoneInProc(done) if done.is_attention()
                )
                && this.conn.read_strict_token_type(true).await?.is_some()
            {
                return Err(Error::Protocol(
                    "another token followed the Attention acknowledgement".into(),
                ));
            }

            Ok(Some((token, this)))
        });

        Box::pin(RoundTripTimeout::new(
            command_timeout,
            Some(poison),
            Box::pin(stream),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::TokenStream;
    use crate::client::Connection;
    use crate::tds::codec::{PacketStatus, PacketType};
    use crate::{Error, SqlReadBytes};
    use futures_util::{
        io::{AsyncRead, AsyncWrite},
        TryStreamExt,
    };
    use std::io;
    use std::pin::Pin;
    use std::task::{Context as TaskContext, Poll};

    // A mock stream that hands out a fixed byte script to `poll_read` (the raw
    // TDS packet bytes a server would have written) and swallows every write.
    // Once the script is exhausted it reports clean EOF (`Ok(0)`), exactly like
    // a closed connection with no more packets on the wire.
    struct MockStream {
        data: Vec<u8>,
        pos: usize,
    }

    impl MockStream {
        fn new(data: Vec<u8>) -> Self {
            Self { data, pos: 0 }
        }
    }

    impl AsyncRead for MockStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            let remaining = &self.data[self.pos..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.pos += n;
            Poll::Ready(Ok(n))
        }
    }

    impl AsyncWrite for MockStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    // --- Wire-byte builders -------------------------------------------------
    // Each returns a token exactly as it appears on the wire (leading token-type
    // byte + body), built from the same layouts the decoders parse. See
    // `token_done.rs`, `token_error.rs`, and `token_env_change.rs`.

    fn write_b_varchar(buf: &mut Vec<u8>, s: &str) {
        buf.push(s.encode_utf16().count() as u8);
        for unit in s.encode_utf16() {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
    }

    fn write_us_varchar(buf: &mut Vec<u8>, s: &str) {
        buf.extend_from_slice(&(s.encode_utf16().count() as u16).to_le_bytes());
        for unit in s.encode_utf16() {
            buf.extend_from_slice(&unit.to_le_bytes());
        }
    }

    // DONE token (0xFD): status u16, cur_cmd u16, done_rows u64 (8-byte width
    // for the default TDS 7.2+ context).
    fn done_token(status: u16, cur_cmd: u16, rows: u64) -> Vec<u8> {
        let mut v = vec![0xFDu8];
        v.extend_from_slice(&status.to_le_bytes());
        v.extend_from_slice(&cur_cmd.to_le_bytes());
        v.extend_from_slice(&rows.to_le_bytes());
        v
    }

    // ERROR token (0xAA): u16 length prefix, then the ERROR/INFO body. The
    // default test context is TDS 7.2+, so LineNumber is a 4-byte LONG.
    fn error_token(code: u32, message: &str, server: &str, procedure: &str, line: u32) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&code.to_le_bytes());
        body.push(1); // state
        body.push(16); // class
        write_us_varchar(&mut body, message);
        write_b_varchar(&mut body, server);
        write_b_varchar(&mut body, procedure);
        body.extend_from_slice(&line.to_le_bytes());

        let mut v = vec![0xAAu8];
        v.extend_from_slice(&(body.len() as u16).to_le_bytes());
        v.extend_from_slice(&body);
        v
    }

    // ENVCHANGE token (0xE3) of type Routing (20): u16 length prefix over the
    // type byte + payload.
    fn envchange_routing(port: u16, host: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u16.to_le_bytes()); // routing data value length (unused)
        payload.push(0); // protocol, always 0 (tcp)
        payload.extend_from_slice(&port.to_le_bytes());
        payload.extend_from_slice(&(host.encode_utf16().count() as u16).to_le_bytes());
        for unit in host.encode_utf16() {
            payload.extend_from_slice(&unit.to_le_bytes());
        }

        let mut body = vec![20u8];
        body.extend_from_slice(&payload);

        let mut v = vec![0xE3u8];
        v.extend_from_slice(&(body.len() as u16).to_le_bytes());
        v.extend_from_slice(&body);
        v
    }

    // ENVCHANGE token (0xE3) of type PacketSize (4): new/old sizes as B_VARCHAR
    // decimal strings that the decoder parses into u32.
    fn envchange_packet_size(new: &str, old: &str) -> Vec<u8> {
        let mut payload = Vec::new();
        write_b_varchar(&mut payload, new);
        write_b_varchar(&mut payload, old);

        let mut body = vec![4u8];
        body.extend_from_slice(&payload);

        let mut v = vec![0xE3u8];
        v.extend_from_slice(&(body.len() as u16).to_le_bytes());
        v.extend_from_slice(&body);
        v
    }

    fn response_packet_bytes(status: PacketStatus, payload: &[u8]) -> Vec<u8> {
        let [hi, lo] = u16::try_from(payload.len() + 8).unwrap().to_be_bytes();
        let mut bytes = vec![
            PacketType::TabularResult as u8,
            status as u8,
            hi,
            lo,
            0,
            0,
            1,
            0,
        ];
        bytes.extend(payload);
        bytes
    }

    fn packet_bytes(payload: &[u8]) -> Vec<u8> {
        response_packet_bytes(PacketStatus::EndOfMessage, payload)
    }

    fn conn_over(payload: &[u8]) -> Connection<MockStream> {
        Connection::test_over(MockStream::new(packet_bytes(payload)), false)
    }

    // --- (a) flush_done precedence -----------------------------------------

    #[tokio::test]
    async fn flush_done_error_beats_routing_beats_done() {
        // [ERROR][ENVCHANGE Routing][DONE]: the ERROR must win over the routing
        // redirect, which in turn would win over a plain DONE. Locks the
        // precedence in `flush_done`'s match on (last_error, routing).
        let mut payload = Vec::new();
        payload.extend_from_slice(&error_token(1205, "boom", "srv", "proc", 7));
        payload.extend_from_slice(&envchange_routing(1433, "other.example.com"));
        payload.extend_from_slice(&done_token(0, 0, 0));

        let mut conn = conn_over(&payload);
        let err = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect_err("an ERROR token must surface as an error, not Ok(DONE)");

        match err {
            Error::Server(e) => assert_eq!(e.code(), 1205),
            other => panic!("expected Error::Server, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn flush_done_routing_beats_done() {
        // [ENVCHANGE Routing][DONE] with no ERROR: the routing redirect wins
        // over a plain DONE.
        let mut payload = Vec::new();
        payload.extend_from_slice(&envchange_routing(1433, "other.example.com"));
        payload.extend_from_slice(&done_token(0, 0, 0));

        let mut conn = conn_over(&payload);
        let err = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect_err("a routing env-change must surface as a Routing error");

        match err {
            Error::Routing { host, port } => {
                assert_eq!(host, "other.example.com");
                assert_eq!(port, 1433);
            }
            other => panic!("expected Error::Routing, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn flush_done_plain_done_is_ok() {
        // A lone [DONE] returns Ok(TokenDone).
        let mut conn = conn_over(&done_token(0, 0, 0));
        let done = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect("a plain DONE must succeed");
        assert!(done.is_final());
    }

    // --- (b) get_env_change packet-size bound ------------------------------

    #[tokio::test]
    async fn env_change_packet_size_below_512_is_protocol_error() {
        // A negotiated packet size below the 512..=32767 range must be rejected
        // (would otherwise underflow / spin the send path), not panic.
        let mut conn = conn_over(&envchange_packet_size("8", "4096"));
        let err = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect_err("packet size 8 is below the 512 floor");
        match err {
            Error::Protocol(msg) => assert!(msg.contains("invalid packet size")),
            other => panic!("expected Error::Protocol, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn env_change_packet_size_above_32767_is_protocol_error() {
        let mut conn = conn_over(&envchange_packet_size("40000", "4096"));
        let err = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect_err("packet size 40000 is above the 32767 ceiling");
        match err {
            Error::Protocol(msg) => assert!(msg.contains("invalid packet size")),
            other => panic!("expected Error::Protocol, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn env_change_packet_size_in_range_is_applied() {
        // A valid packet size (8192) is accepted and stored in the context.
        let mut payload = Vec::new();
        payload.extend_from_slice(&envchange_packet_size("8192", "4096"));
        payload.extend_from_slice(&done_token(0, 0, 0));

        let mut conn = conn_over(&payload);
        TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect("an in-range packet size must be accepted");
        assert_eq!(conn.context().packet_size(), 8192);
    }

    // --- (c) try_unfold dispatch -------------------------------------------

    #[tokio::test]
    async fn unknown_token_type_byte_is_protocol_error() {
        // 0x00 is not a defined token type; `TokenType::try_from` must reject it.
        let mut conn = conn_over(&[0x00u8]);
        let err = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect_err("an unknown token byte must be rejected");
        match err {
            Error::Protocol(msg) => assert!(msg.contains("invalid token type")),
            other => panic!("expected Error::Protocol, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn row_before_col_metadata_is_protocol_error() {
        // A ROW token (0xD1) arriving before any COLMETADATA has no cached
        // metadata to parse against and must be a clean protocol error.
        let mut conn = conn_over(&[0xD1u8]);
        let err = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect_err("a ROW before COLMETADATA must error");
        match err {
            Error::Protocol(msg) => assert!(msg.contains("before any COLMETADATA")),
            other => panic!("expected Error::Protocol, got {other:?}"),
        }
    }

    // --- (d) command timeout end-to-end -------------------------------------
    //
    // A server that answers with a first packet and then goes silent mid-result
    // must surface a prompt TimedOut error through the whole
    // Connection -> TokenStream -> RoundTripTimeout read path, rather than
    // hanging (command-timeout arm).

    // Frame a token payload into a single *non-final* (NormalMessage) TDS
    // packet, so the connection expects at least one more packet afterwards.
    fn normal_packet_bytes(payload: &[u8]) -> Vec<u8> {
        response_packet_bytes(PacketStatus::NormalMessage, payload)
    }

    // Serves a fixed script of bytes once, then parks every subsequent read
    // forever — a server that answers and then stalls mid-response. Distinct
    // from `MockStream`, which reports clean EOF once its script is exhausted.
    struct AnswerThenSilent {
        data: Vec<u8>,
        pos: usize,
    }

    impl AsyncRead for AnswerThenSilent {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            buf: &mut [u8],
        ) -> Poll<io::Result<usize>> {
            if self.pos >= self.data.len() {
                // Script exhausted: the server has gone silent. Only the command
                // timeout can unblock the reader now.
                return Poll::Pending;
            }
            let remaining = &self.data[self.pos..];
            let n = remaining.len().min(buf.len());
            buf[..n].copy_from_slice(&remaining[..n]);
            self.pos += n;
            Poll::Ready(Ok(n))
        }
    }

    impl AsyncWrite for AnswerThenSilent {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut TaskContext<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_close(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn attention_rejects_reuse_after_an_interrupted_row() {
        // COLMETADATA for one unnamed INTN(4).
        let mut payload = vec![0x81, 1, 0, 0, 0, 0, 0, 1, 0, 0x26, 4, 0];
        payload.extend([0xd1, 4, 1]); // ROW and its INTN width, but only one value byte.
        let mut conn = Connection::test_over(
            AnswerThenSilent {
                data: normal_packet_bytes(&payload),
                pos: 0,
            },
            false,
        );
        {
            let mut tokens = TokenStream::new(&mut conn).try_unfold();
            assert!(matches!(
                tokens.try_next().await.unwrap(),
                Some(super::ReceivedToken::NewResultset(_)),
            ));
            assert!(futures_util::poll!(tokens.try_next()).is_pending());
        }

        let Poll::Ready(Err(err)) = futures_util::poll!(Box::pin(conn.cancel_request())) else {
            panic!("cancellation tried to decode an interrupted row");
        };
        assert!(err.to_string().contains("interrupted token"), "{err}");
        assert!(conn.ensure_not_poisoned().is_err());
    }

    #[tokio::test]
    async fn attention_can_start_if_the_prior_read_consumed_no_token_byte() {
        let mut conn = Connection::test_over(
            AnswerThenSilent {
                data: Vec::new(),
                pos: 0,
            },
            false,
        );
        {
            let mut tokens = TokenStream::new(&mut conn).try_unfold();
            assert!(futures_util::poll!(tokens.try_next()).is_pending());
        }

        assert!(futures_util::poll!(Box::pin(conn.cancel_request())).is_pending());
        assert!(conn.ensure_not_poisoned().is_err());
    }

    #[tokio::test]
    async fn attention_crosses_messages_while_an_ordinary_stream_stops() {
        let response = done_token(0x02, 0, 0);
        let ack = done_token(0x20, 0, 0);
        let mut wire = packet_bytes(&response);
        wire.extend(packet_bytes(&ack));

        let mut conn = Connection::test_over(MockStream::new(wire.clone()), false);
        let mut tokens = TokenStream::new(&mut conn).try_unfold();
        assert!(matches!(
            tokens.try_next().await.unwrap(),
            Some(super::ReceivedToken::Done(done)) if !done.is_attention()
        ));
        assert!(tokens.try_next().await.unwrap().is_none());

        let mut conn = Connection::test_over(MockStream::new(wire), false);
        assert!(conn.cancel_request().await.unwrap().is_attention());
        assert!(conn.is_eof());
    }

    #[tokio::test]
    async fn attention_rejects_an_ack_with_done_more() {
        let mut conn = conn_over(&done_token(0x20 | 0x01, 0, 0));
        assert!(conn.cancel_request().await.is_err());
        assert!(conn.ensure_not_poisoned().is_err());
    }

    #[tokio::test]
    async fn query_columns_preserves_done_errors_for_observers() {
        use crate::QueryStream;
        for (status, expected) in [(0x02, true), (0x100, true), (0x10, false)] {
            let mut conn = conn_over(&done_token(status, 0, 0));
            let evidence = conn.observe_response();
            let mut stream = QueryStream::new(
                TokenStream::new(&mut conn).try_unfold(),
                evidence,
                crate::tds::stream::QueryRequest::SqlBatch,
            );
            assert!(stream.columns().await.unwrap().is_none());
            assert!(stream.try_next().await.unwrap().is_none());
            assert_eq!(stream.has_done_error(), expected);
        }
    }

    fn query_client(wire: Vec<u8>) -> crate::Client<MockStream> {
        // The initial empty framed response gives the first send an idle wire.
        let mut bytes = packet_bytes(&[]);
        bytes.extend(wire);
        crate::Client {
            connection: Connection::test_over(MockStream::new(bytes), false),
        }
    }

    #[tokio::test]
    async fn query_completion_wire_rejects_bad_headers_and_isolates_the_next_response() {
        for bad_packet in [
            (PacketType::SQLBatch, PacketStatus::EndOfMessage),
            (PacketType::TabularResult, PacketStatus::ResetConnection),
        ] {
            let done = done_token(0x10, 0, 7);
            let split = if bad_packet.1 == PacketStatus::EndOfMessage {
                done.len()
            } else {
                8
            };
            let mut wire = response_packet_bytes(bad_packet.1, &done[..split]);
            wire[0] = bad_packet.0 as u8;
            if split != done.len() {
                wire.extend(packet_bytes(&done[split..]));
            }
            wire.extend(packet_bytes(&done_token(0x10, 0, 9)));
            let mut client = query_client(wire);
            {
                let mut result = client.simple_query("first").await.unwrap();
                assert!(result.try_next().await.unwrap().is_none());
                assert!(!result.has_clean_terminal_completion());
                assert_eq!(result.lone_top_level_affected_count(), None);
            }
            let mut result = client.simple_query("second").await.unwrap();
            assert!(result.try_next().await.unwrap().is_none());
            assert!(result.has_clean_idle_sql_batch_completion());
            assert_eq!(result.lone_top_level_affected_count(), Some(9));
        }
    }

    #[tokio::test]
    async fn query_completion_wire_requires_tokens_to_stay_within_one_message() {
        let done = done_token(0x10, 0, 7);
        for (split, eom) in [(8, false), (8, true), (0, true)] {
            let (prefix, suffix) = done.split_at(split);
            let mut wire = if eom {
                packet_bytes(prefix)
            } else {
                normal_packet_bytes(prefix)
            };
            wire.extend(packet_bytes(suffix));
            let mut client = query_client(wire);
            let mut result = client.simple_query("write").await.unwrap();
            // Legacy decoding returns the same result even across EOM.
            assert!(result.try_next().await.unwrap().is_none());
            assert_eq!(result.has_clean_terminal_completion(), !eom);
            assert_eq!(result.lone_top_level_affected_count(), (!eom).then_some(7));
        }
    }

    #[tokio::test]
    async fn query_completion_wire_keeps_rpc_proof_and_rejects_contradictory_idle_batch() {
        for token_type in [0xFE, 0xFD] {
            let mut done = done_token(0x10, 0, 7);
            done[0] = token_type;
            let return_status = [0x79, 0, 0, 0, 0];
            for bound_query in [false, true] {
                for invalid_header in [false, true] {
                    let mut wire = packet_bytes(&[return_status.as_slice(), &done].concat());
                    if invalid_header {
                        wire[0] = PacketType::SQLBatch as u8;
                    }
                    let mut client = query_client(wire);
                    let mut result = if bound_query {
                        crate::Query::new("rpc").query(&mut client).await.unwrap()
                    } else {
                        client.query("rpc", &[]).await.unwrap()
                    };
                    assert!(!result.has_clean_terminal_completion());
                    assert!(result.try_next().await.unwrap().is_none());
                    assert_eq!(result.has_clean_terminal_completion(), !invalid_header);
                    assert!(!result.has_clean_idle_sql_batch_completion());
                    assert_eq!(result.lone_top_level_affected_count(), None);
                }
            }
        }
        let mut client = query_client(packet_bytes(&done_token(0x14, 0, 7)));
        let mut result = client.simple_query("synthetic DONE_INXACT").await.unwrap();
        assert!(result.try_next().await.unwrap().is_none());
        assert!(result.has_clean_terminal_completion());
        assert!(!result.has_clean_idle_sql_batch_completion());
        assert_eq!(result.lone_top_level_affected_count(), Some(7));
    }

    const QUERY_METADATA: &[u8] = &[0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0x38, 0];

    async fn assert_int_result(result: &mut crate::QueryStream<'_>, index: usize, value: i32) {
        let metadata = result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_metadata()
            .unwrap();
        assert_eq!(metadata.result_index(), index);
        assert_eq!(metadata.columns().len(), 1);
        let row = result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_row()
            .unwrap();
        assert_eq!(row.result_index(), index);
        assert_eq!(row.get::<i32, _>(0), Some(value));
    }

    const RETURN_STATUS: &[u8] = &[0x79, 0, 0, 0, 0];
    const RETURN_VALUE: &[u8] = &[0xAC, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0x38, 42, 0, 0, 0];

    #[tokio::test]
    async fn query_completion_panel_does_not_attribute_procedure_return_tokens() {
        let row = [0xD1, 42, 0, 0, 0];
        let done = done_token(0x10, 0, 7);
        for returned in [RETURN_STATUS, RETURN_VALUE] {
            for show_result in [false, true] {
                let items = if show_result {
                    [QUERY_METADATA, &row].concat()
                } else {
                    Vec::new()
                };
                let mut client =
                    query_client(packet_bytes(&[items.as_slice(), returned, &done].concat()));
                let mut result = client.simple_query("counted completion").await.unwrap();
                if show_result {
                    assert_int_result(&mut result, 0, 42).await;
                }
                assert!(result.try_next().await.unwrap().is_none());
                assert!(result.has_clean_terminal_completion());
                assert_eq!(
                    result.lone_top_level_affected_count(),
                    None,
                    "token {:#x}, with rows {show_result}",
                    returned[0]
                );
            }
        }
    }

    #[tokio::test]
    async fn query_completion_panel_preserves_procedure_completion() {
        let row = [0xD1, 42, 0, 0, 0];
        let mut in_proc = done_token(0x01, 0, 0);
        in_proc[0] = 0xFF;
        let mut procedure = done_token(0x01, 0, 0);
        procedure[0] = 0xFE;
        let done = done_token(0, 0, 0);
        let wire = packet_bytes(
            &[
                QUERY_METADATA,
                &row,
                &in_proc,
                RETURN_STATUS,
                &procedure,
                &done,
            ]
            .concat(),
        );
        let mut client = query_client(wire);
        let mut result = client.simple_query("EXEC dbo.example").await.unwrap();
        assert_int_result(&mut result, 0, 42).await;
        assert!(result.try_next().await.unwrap().is_none());
        assert!(result.has_clean_terminal_completion());
        assert_eq!(result.lone_top_level_affected_count(), None);
    }

    #[tokio::test]
    async fn query_completion_panel_rejects_login_tokens_without_decode_errors() {
        let login_ack = [0xAD, 10, 0, 1, 0x74, 0, 0, 4, 0, 0, 0, 0, 0];
        let feature_ack = [0xAE, 0xFF];
        let sspi = [0xED, 1, 0, 1];
        let fed_auth = [0xEE, 4, 0, 0, 0, 0, 0, 0, 0];
        let packet_size = envchange_packet_size("4096", "4096");
        let mirror = [0xE3, 4, 0, 13, 1, b'p', 0];
        let routing = envchange_routing(1433, "alt.example.com");
        let counted = done_token(0x10, 0, 7);
        for token in [
            login_ack.as_slice(),
            &feature_ack,
            &sspi,
            &fed_auth,
            &packet_size,
            &mirror,
            &routing,
        ] {
            let mut client = query_client(packet_bytes(&[token, &counted].concat()));
            let mut result = client.simple_query("counted completion").await.unwrap();
            assert!(result.try_next().await.unwrap().is_none());
            assert!(
                !result.has_clean_terminal_completion(),
                "token {:#x}",
                token[0]
            );
            assert!(!result.has_clean_idle_sql_batch_completion());
            assert_eq!(result.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn query_completion_panel_requires_a_boundary_between_sql_batch_results() {
        let first = [0xD1, 42, 0, 0, 0];
        let second = [0xD1, 43, 0, 0, 0];
        let more = done_token(0x11, 0, 1);
        let done = done_token(0x10, 0, 1);
        for (request, boundary, clean) in [
            ("batch", more.as_slice(), true),
            ("rpc", &[][..], true),
            ("batch", &[][..], false),
        ] {
            let wire = if request == "rpc" {
                let mut procedure = done_token(0, 0, 0);
                procedure[0] = 0xFE;
                packet_bytes(
                    &[
                        QUERY_METADATA,
                        &first,
                        QUERY_METADATA,
                        &second,
                        RETURN_STATUS,
                        &procedure,
                    ]
                    .concat(),
                )
            } else {
                packet_bytes(
                    &[
                        QUERY_METADATA,
                        &first,
                        boundary,
                        QUERY_METADATA,
                        &second,
                        &done,
                    ]
                    .concat(),
                )
            };
            let mut client = query_client(wire);
            let mut result = if request == "rpc" {
                client
                    .query("SET NOCOUNT ON; SELECT 42; SELECT 43", &[])
                    .await
                    .unwrap()
            } else {
                client.simple_query("SELECT 42; SELECT 43").await.unwrap()
            };
            assert_int_result(&mut result, 0, 42).await;
            assert_int_result(&mut result, 1, 43).await;
            assert!(result.try_next().await.unwrap().is_none());
            assert_eq!(
                result.has_clean_terminal_completion(),
                clean,
                "{request} with boundary: {}",
                !boundary.is_empty()
            );
            assert_eq!(
                result.has_clean_idle_sql_batch_completion(),
                request == "batch" && clean
            );
            assert_eq!(result.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn query_completion_panel_accepts_evidenced_nocount_exec() {
        let first = [0xD1, 42, 0, 0, 0];
        let second = [0xD1, 43, 0, 0, 0];
        let done = done_token(0x10, 0, 7);
        let mut in_proc = done_token(0x11, 0, 1);
        in_proc[0] = 0xFF;
        for (in_proc, doneproc_status) in [(&[][..], 0), (&[][..], 1), (in_proc.as_slice(), 1)] {
            let mut procedure = done_token(doneproc_status, 0, 0);
            procedure[0] = 0xFE;
            let final_done = if doneproc_status == 0 { &[][..] } else { &done };
            let mut client = query_client(packet_bytes(
                &[
                    QUERY_METADATA,
                    &first,
                    QUERY_METADATA,
                    &second,
                    in_proc,
                    RETURN_STATUS,
                    &procedure,
                    final_done,
                ]
                .concat(),
            ));
            let mut result = client.simple_query("EXEC dbo.example").await.unwrap();
            assert_int_result(&mut result, 0, 42).await;
            assert_int_result(&mut result, 1, 43).await;
            assert!(result.try_next().await.unwrap().is_none());
            assert!(
                result.has_clean_terminal_completion(),
                "DONEPROC status {doneproc_status:#x}"
            );
            assert_eq!(
                result.has_clean_idle_sql_batch_completion(),
                doneproc_status == 1
            );
            assert_eq!(result.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn query_completion_panel_rejects_an_unevidenced_result_gap() {
        let first = [0xD1, 42, 0, 0, 0];
        let second = [0xD1, 43, 0, 0, 0];
        let done = done_token(0x10, 0, 7);
        let mut procedure = done_token(0x01, 0, 0);
        procedure[0] = 0xFE;
        let mut failed_procedure = done_token(0x03, 0, 0);
        failed_procedure[0] = 0xFE;
        let empty = &[][..];
        for (description, prefix, before_last_row, returned, closing_completion) in [
            (
                "return status followed by plain DONE",
                empty,
                empty,
                RETURN_STATUS,
                empty,
            ),
            (
                "RETURNVALUE alone",
                empty,
                empty,
                RETURN_VALUE,
                procedure.as_slice(),
            ),
            (
                "prefetched stale return status",
                RETURN_STATUS,
                empty,
                empty,
                &procedure,
            ),
            (
                "return status followed by another row",
                empty,
                RETURN_STATUS,
                empty,
                &procedure,
            ),
            (
                "failed DONEPROC",
                empty,
                empty,
                RETURN_STATUS,
                &failed_procedure,
            ),
        ] {
            let mut client = query_client(packet_bytes(
                &[
                    prefix,
                    QUERY_METADATA,
                    &first,
                    QUERY_METADATA,
                    before_last_row,
                    &second,
                    returned,
                    closing_completion,
                    &done,
                ]
                .concat(),
            ));
            let mut result = client.simple_query("EXEC dbo.example").await.unwrap();
            assert_int_result(&mut result, 0, 42).await;
            assert_int_result(&mut result, 1, 43).await;
            assert!(result.try_next().await.unwrap().is_none());
            assert!(!result.has_clean_terminal_completion(), "{description}");
            assert!(
                !result.has_clean_idle_sql_batch_completion(),
                "{description}"
            );
            assert_eq!(
                result.lone_top_level_affected_count(),
                None,
                "{description}"
            );
        }
    }

    #[tokio::test]
    async fn query_completion_panel_checks_rpc_in_batch_before_more() {
        let row = [0xD1, 42, 0, 0, 0];
        for (rpc, kind, status, clean) in [
            (true, 0xFE, 0x01, true),
            (true, 0xFE, 0x81, false),
            (true, 0xFD, 0x81, false),
            (true, 0xFF, 0x81, false),
            (false, 0xFD, 0x81, false),
            (false, 0xFE, 0x81, false),
        ] {
            let mut first = done_token(status, 0, 0);
            first[0] = kind;
            let mut final_done = done_token(0x10, 0, 1);
            if rpc {
                final_done[0] = 0xFE;
            }
            let mut client = query_client(packet_bytes(
                &[first.as_slice(), QUERY_METADATA, &row, &final_done].concat(),
            ));
            let mut result = if rpc {
                client.query("rpc", &[]).await.unwrap()
            } else {
                client.simple_query("batch").await.unwrap()
            };
            assert_int_result(&mut result, 0, 42).await;
            assert!(result.try_next().await.unwrap().is_none());
            assert_eq!(
                result.has_clean_terminal_completion(),
                clean,
                "RPC {rpc}, token {kind:#x}, status {status:#x}"
            );
            assert_eq!(result.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn query_completion_panel_idle_proof_reads_the_final_descriptor() {
        // BEGIN and COMMIT transaction ENVCHANGE for the same nonzero descriptor.
        let begin = [0xE3, 11, 0, 8, 8, 3, 2, 1, 0, 0, 0, 0, 0, 0];
        let commit = [0xE3, 11, 0, 9, 0, 8, 3, 2, 1, 0, 0, 0, 0, 0];
        let done = done_token(0, 0, 0);
        let counted = done_token(0x10, 0, 7);
        let mut wire = packet_bytes(&[begin.as_slice(), &done].concat());
        wire.extend(packet_bytes(&counted));
        wire.extend(packet_bytes(&done));
        wire.extend(packet_bytes(&[commit.as_slice(), &done].concat()));
        let mut client = query_client(wire);
        let mut observations = Vec::new();
        for sql in [
            "BEGIN TRANSACTION",
            "UPDATE t SET x = 1",
            "COMMIT TRANSACTION",
            "COMMIT TRANSACTION",
        ] {
            let mut result = client.simple_query(sql).await.unwrap();
            assert!(!result.has_clean_idle_sql_batch_completion());
            assert!(result.try_next().await.unwrap().is_none());
            assert!(result.has_clean_terminal_completion());
            observations.push((
                result.has_clean_idle_sql_batch_completion(),
                result.lone_top_level_affected_count(),
            ));
        }
        assert_eq!(
            observations,
            [(false, None), (false, Some(7)), (false, None), (true, None)]
        );
    }

    #[tokio::test]
    async fn query_completion_panel_preserves_rows_before_flag_only_terminal_errors() {
        let row = [0xD1, 42, 0, 0, 0];
        for status in [0x12, 0x110] {
            let done = done_token(status, 0, 1);
            let mut client = query_client(packet_bytes(&[QUERY_METADATA, &row, &done].concat()));
            let mut result = client
                .simple_query("visible result then failed completion")
                .await
                .unwrap();
            assert_int_result(&mut result, 0, 42).await;
            assert!(result.try_next().await.unwrap().is_none());
            assert!(result.has_done_error());
            assert!(
                !result.has_clean_terminal_completion(),
                "status {status:#x}"
            );
            assert!(!result.has_clean_idle_sql_batch_completion());
            assert_eq!(result.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn query_completion_panel_passively_rejects_overlong_packets() {
        let done = done_token(0x10, 0, 7);
        let mut extra_info = error_token(0, "", "", "", 0);
        extra_info[0] = 0xAB;
        for (message_length, extra, packet_length, clean) in [
            (16_356, extra_info.as_slice(), 32_767, true),
            (16_365, &[][..], 32_768, false),
        ] {
            let mut info = error_token(0, &"x".repeat(message_length), "", "", 0);
            info[0] = 0xAB;
            let wire = packet_bytes(&[info.as_slice(), extra, &done].concat());
            assert_eq!(wire.len(), packet_length);
            let mut client = query_client(wire);
            client.connection.context_mut().set_packet_size(32_767);
            let mut result = client
                .simple_query("counted completion with notice")
                .await
                .unwrap();
            assert!(result.try_next().await.unwrap().is_none());
            assert_eq!(result.has_clean_terminal_completion(), clean);
            assert_eq!(result.lone_top_level_affected_count(), clean.then_some(7));
        }
    }

    #[tokio::test]
    async fn query_completion_wire_does_not_change_metadata_or_rows() {
        let row = [0xD1, 42, 0, 0, 0];
        let done = done_token(0x10, 0, 1);
        let mut client = query_client(packet_bytes(&[QUERY_METADATA, &row, &done].concat()));
        let mut result = client.simple_query("select").await.unwrap();
        assert!(!result.has_clean_terminal_completion());
        assert!(result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_metadata()
            .is_some());
        let row = result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_row()
            .unwrap();
        assert_eq!(row.get::<i32, _>(0), Some(42));
        assert!(!result.has_clean_terminal_completion());
        assert_eq!(result.lone_top_level_affected_count(), None);
        assert!(result.try_next().await.unwrap().is_none());
        assert!(result.has_clean_idle_sql_batch_completion());
    }

    async fn client_after_int_result(next: &[u8]) -> crate::Client<MockStream> {
        let row = [0xD1, 11, 0, 0, 0];
        let done = done_token(0x10, 0, 1);
        let mut wire = packet_bytes(&[QUERY_METADATA, &row, &done].concat());
        wire.extend(packet_bytes(next));
        let mut client = query_client(wire);
        let rows = client
            .simple_query("seed metadata")
            .await
            .unwrap()
            .into_first_result()
            .await
            .unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].get::<i32, _>(0), Some(11));
        client
    }

    #[tokio::test]
    async fn query_completion_wire_rejects_orphan_row_in_a_later_response() {
        let row = [0xD1, 17, 0, 0, 0];
        let done = done_token(0x10, 0, 1);
        let mut client = client_after_int_result(&[row.as_slice(), &done].concat()).await;
        let mut result = client.simple_query("rowless response").await.unwrap();
        assert!(result.try_next().await.unwrap().is_none());
        assert!(!result.has_clean_terminal_completion());
        assert!(!result.has_clean_idle_sql_batch_completion());
        assert_eq!(result.lone_top_level_affected_count(), None);
    }

    #[tokio::test]
    async fn query_completion_wire_rejects_orphan_nbcrow_before_current_metadata() {
        let orphan = [0xD2, 0, 17, 0, 0, 0];
        let row = [0xD1, 42, 0, 0, 0];
        let done = done_token(0x10, 0, 1);
        let mut client =
            client_after_int_result(&[orphan.as_slice(), QUERY_METADATA, &row, &done].concat())
                .await;
        let mut result = client.simple_query("visible result").await.unwrap();
        assert_eq!(result.columns().await.unwrap().unwrap().len(), 1);
        assert!(result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_metadata()
            .is_some());
        let row = result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_row()
            .unwrap();
        assert_eq!(row.get::<i32, _>(0), Some(42));
        assert!(result.try_next().await.unwrap().is_none());
        assert!(!result.has_clean_terminal_completion());
        assert!(!result.has_clean_idle_sql_batch_completion());
        assert_eq!(result.lone_top_level_affected_count(), None);
    }

    #[tokio::test]
    async fn query_completion_wire_rejects_orphan_row_after_result_completion() {
        let row = [0xD1, 42, 0, 0, 0];
        let orphan = [0xD1, 17, 0, 0, 0];
        let more = done_token(0x11, 0, 1);
        let done = done_token(0x10, 0, 1);
        let mut client = query_client(packet_bytes(
            &[QUERY_METADATA, &row, &more, &orphan, &done].concat(),
        ));
        let mut result = client.simple_query("visible results").await.unwrap();
        assert!(result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_metadata()
            .is_some());
        for value in [42, 17] {
            let row = result
                .try_next()
                .await
                .unwrap()
                .unwrap()
                .into_row()
                .unwrap();
            assert_eq!(row.get::<i32, _>(0), Some(value));
        }
        assert!(result.try_next().await.unwrap().is_none());
        assert!(!result.has_clean_terminal_completion());
    }

    #[tokio::test]
    async fn query_completion_wire_rejects_row_after_no_metadata_marker() {
        let no_metadata_and_row = [0x81, 0xFF, 0xFF, 0xD1];
        let done = done_token(0x10, 0, 1);
        let mut client = query_client(packet_bytes(
            &[no_metadata_and_row.as_slice(), &done].concat(),
        ));
        let mut result = client.simple_query("empty columns").await.unwrap();
        let metadata = result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_metadata()
            .unwrap();
        assert!(metadata.columns().is_empty());
        let row = result
            .try_next()
            .await
            .unwrap()
            .unwrap()
            .into_row()
            .unwrap();
        assert_eq!(row.len(), 0);
        assert!(result.try_next().await.unwrap().is_none());
        assert!(!result.has_clean_terminal_completion());
    }

    // ALTMETADATA for one INT aggregate with the compute id 7.
    const QUERY_ALT_METADATA: &[u8] = &[0x88, 1, 0, 7, 0, 0, 0x4F, 1, 0, 0, 0, 0, 0, 0, 0, 0x38, 0];

    #[tokio::test]
    async fn query_completion_wire_rejects_unreported_alternate_metadata() {
        let done = done_token(0x10, 0, 1);
        let mut client = query_client(packet_bytes(&[QUERY_ALT_METADATA, &done].concat()));
        let mut result = client.simple_query("hidden result").await.unwrap();
        assert!(result.try_next().await.unwrap().is_none());
        assert!(!result.has_clean_terminal_completion());
        assert_eq!(result.lone_top_level_affected_count(), None);
    }

    #[tokio::test]
    async fn query_completion_wire_rejects_unreported_alternate_row() {
        let row = [0xD3, 7, 0, 42, 0, 0, 0];
        let done = done_token(0x10, 0, 1);
        let mut wire = packet_bytes(&[QUERY_ALT_METADATA, &done].concat());
        wire.extend(packet_bytes(&[row.as_slice(), &done].concat()));
        let mut client = query_client(wire);
        assert!(client
            .simple_query("seed alternate metadata")
            .await
            .unwrap()
            .into_results()
            .await
            .unwrap()
            .is_empty());
        let mut result = client.simple_query("hidden row").await.unwrap();
        assert!(result.try_next().await.unwrap().is_none());
        assert!(!result.has_clean_terminal_completion());
        assert_eq!(result.lone_top_level_affected_count(), None);
    }

    #[tokio::test]
    async fn query_completion_wire_rejects_truncation_and_server_error() {
        let done = done_token(0x10, 0, 7);
        let error = error_token(1205, "boom", "srv", "proc", 7);
        let cases = [
            (packet_bytes(&[QUERY_METADATA, &done[..8]].concat()), false),
            (
                normal_packet_bytes(&[QUERY_METADATA, &done].concat()),
                false,
            ),
            (
                packet_bytes(&[QUERY_METADATA, &done, &error].concat()),
                true,
            ),
        ];
        for (wire, server_error) in cases {
            let mut client = query_client(wire);
            let mut result = client.simple_query("read").await.unwrap();
            assert!(result
                .try_next()
                .await
                .unwrap()
                .unwrap()
                .into_metadata()
                .is_some());
            assert_eq!(
                matches!(result.try_next().await.unwrap_err(), Error::Server(_)),
                server_error
            );
            assert!(result.try_next().await.unwrap().is_none());
            assert!(!result.has_clean_terminal_completion());
            assert!(!result.has_clean_idle_sql_batch_completion());
            assert_eq!(result.lone_top_level_affected_count(), None);
        }
    }

    #[tokio::test]
    async fn attention_preserves_the_eom_of_a_buffered_packet() {
        let ack = done_token(0x20, 0, 0);
        let (prefix, suffix) = ack.split_at(8);
        let metadata = [0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0x38, 0];
        let mut wire = packet_bytes(&[metadata.as_slice(), prefix].concat());
        wire.extend(packet_bytes(suffix));
        let mut conn = Connection::test_over(MockStream::new(wire), false);
        {
            let mut tokens = TokenStream::new(&mut conn).try_unfold();
            assert!(matches!(
                tokens.try_next().await.unwrap(),
                Some(super::ReceivedToken::NewResultset(_)),
            ));
        }

        assert!(conn.cancel_request().await.is_err());
        assert!(conn.ensure_not_poisoned().is_err());
    }

    #[tokio::test]
    async fn attention_rejects_a_client_batch_packet_with_ack_payload() {
        let mut wire = packet_bytes(&done_token(0x20, 0, 0));
        wire[0] = PacketType::SQLBatch as u8;
        let mut conn = Connection::test_over(MockStream::new(wire), false);
        assert!(conn.cancel_request().await.is_err());
        assert!(conn.ensure_not_poisoned().is_err());
    }

    #[tokio::test]
    async fn attention_rejects_a_client_reset_flag_in_the_ack_body_packet() {
        let ack = done_token(0x20, 0, 0);
        let (prefix, suffix) = ack.split_at(8);
        let mut wire = normal_packet_bytes(prefix);
        let mut tail = normal_packet_bytes(suffix);
        tail[1] = PacketStatus::ResetConnection as u8;
        wire.extend(tail);
        wire.extend(packet_bytes(&[]));
        let mut conn = Connection::test_over(MockStream::new(wire), false);
        assert!(conn.cancel_request().await.is_err());
        assert!(conn.ensure_not_poisoned().is_err());
    }

    #[tokio::test]
    async fn attention_rejects_an_invalid_packet_already_consumed_by_the_user_decoder() {
        let metadata = [0x81, 1, 0, 0, 0, 0, 0, 0, 0, 0x38, 0];
        let (prefix, suffix) = metadata.split_at(4);
        let mut wire = normal_packet_bytes(prefix);
        wire[0] = PacketType::SQLBatch as u8;
        wire.extend(packet_bytes(suffix));
        wire.extend(packet_bytes(&done_token(0x20, 0, 0)));
        let mut conn = Connection::test_over(MockStream::new(wire), false);
        {
            // Ordinary reads retain their behavior. The newest header is valid,
            // but some of the metadata was decoded from the bad packet.
            let mut tokens = TokenStream::new(&mut conn).try_unfold();
            assert!(matches!(
                tokens.try_next().await.unwrap(),
                Some(super::ReceivedToken::NewResultset(_)),
            ));
        }
        assert!(conn.cancel_request().await.is_err());
        assert!(conn.ensure_not_poisoned().is_err());
    }

    #[tokio::test]
    async fn attention_validates_only_the_current_request_headers() {
        use crate::tds::codec::{BatchRequest, PacketHeader};

        let mut wire = packet_bytes(&done_token(0, 0, 0));
        wire[0] = PacketType::SQLBatch as u8;
        wire.extend(packet_bytes(&done_token(0x20, 0, 0)));
        let mut conn = Connection::test_over(MockStream::new(wire), false);
        assert!(TokenStream::new(&mut conn).flush_done().await.is_ok());

        let request = BatchRequest::new("SELECT 1", [0; 8]);
        conn.send(PacketHeader::batch(1), request).await.unwrap();
        assert!(conn.cancel_request().await.unwrap().is_attention());
    }

    #[tokio::test]
    async fn attention_failure_leaves_the_connection_unusable() {
        let mut conn = conn_over(&done_token(0, 0, 0));
        assert!(conn.cancel_request().await.is_err());
        assert!(conn.ensure_not_poisoned().is_err());
    }

    fn is_timed_out(err: &Error) -> bool {
        matches!(err, Error::Io { kind, .. } if *kind == io::ErrorKind::TimedOut)
    }

    #[tokio::test]
    async fn command_timeout_fires_when_server_stalls_mid_stream() {
        use crate::SqlReadBytes;
        use std::time::{Duration, Instant};

        // First (non-final) packet carries a valid ENVCHANGE but no DONE, then
        // the stream goes silent — so the reader must wait for a packet that
        // never comes.
        let script = normal_packet_bytes(&envchange_packet_size("8192", "4096"));
        let mut conn = Connection::test_over(
            AnswerThenSilent {
                data: script,
                pos: 0,
            },
            false,
        );
        conn.context_mut()
            .set_command_timeout(Some(Duration::from_millis(100)));

        let started = Instant::now();
        let err = TokenStream::new(&mut conn)
            .flush_done()
            .await
            .expect_err("a server that stalls mid-result must not hang the read");

        assert!(
            is_timed_out(&err),
            "expected a TimedOut error, got: {err:?}"
        );
        assert!(
            err.to_string().contains("did not send the next part")
                && err.to_string().contains("out of sync"),
            "command timeout error should be diagnosable, got: {err}"
        );
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "the command timeout must fire promptly, took {:?}",
            started.elapsed()
        );
        // The token that *did* arrive before the stall was still processed.
        assert_eq!(conn.context().packet_size(), 8192);
        // The connection is now desynced (the tail of the timed-out response is
        // still unread): it must be poisoned so a pool cannot silently reuse it
        // and re-hang in `flush_stream` on the still-pending response.
        let reuse = conn.ensure_not_poisoned();
        assert!(
            reuse.is_err(),
            "a command timeout must leave the connection unusable, got: {reuse:?}"
        );
        assert!(
            reuse.unwrap_err().to_string().contains("out of sync"),
            "reuse should be rejected with a command-timeout desync error"
        );
    }

    #[tokio::test]
    async fn no_command_timeout_keeps_waiting_on_a_stalled_server() {
        // With no command timeout configured, a mid-result stall keeps the read
        // pending; an outer guard proves no internal timeout fires.
        let script = normal_packet_bytes(&envchange_packet_size("8192", "4096"));
        let mut conn = Connection::test_over(
            AnswerThenSilent {
                data: script,
                pos: 0,
            },
            false,
        );
        // command_timeout defaults to None on a bare Context.

        let outcome = tokio::time::timeout(std::time::Duration::from_millis(150), async {
            TokenStream::new(&mut conn).flush_done().await
        })
        .await;

        assert!(
            outcome.is_err(),
            "with no command timeout the read should stay pending on the stalled server"
        );
    }
}

// Server-free tests for the `RoundTripTimeout` stream combinator that backs
// `Config::command_timeout`. They assert the per-round-trip semantics directly:
// a stalled server times out promptly, responsive reads pass through, `None`
// disables the bound, and — critically — a slow *consumer* never trips it.
#[cfg(test)]
mod round_trip_timeout_tests {
    use super::{ReceivedToken, RoundTripTimeout};
    use futures_util::stream::{self, BoxStream, StreamExt};
    use std::time::{Duration, Instant};

    fn token() -> ReceivedToken {
        ReceivedToken::ReturnStatus(0)
    }

    fn is_timed_out(err: &crate::Error) -> bool {
        matches!(err, crate::Error::Io { kind, .. } if *kind == std::io::ErrorKind::TimedOut)
    }

    #[tokio::test]
    async fn stalled_server_times_out_promptly() {
        // Inner stream never yields: a server that stops responding mid-result.
        let inner: BoxStream<'static, crate::Result<ReceivedToken>> = stream::pending().boxed();
        let mut s = RoundTripTimeout::new(Some(Duration::from_millis(50)), None, inner);

        let started = Instant::now();
        let item = s.next().await.expect("must yield a timeout error, not end");
        let err = item.expect_err("a stalled server must produce an error");
        assert!(is_timed_out(&err), "expected TimedOut, got: {err:?}");
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "must fire promptly, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn responsive_reads_pass_through_under_the_bound() {
        let inner: BoxStream<'static, crate::Result<ReceivedToken>> =
            stream::iter(vec![Ok(token()), Ok(token()), Ok(token())]).boxed();
        let mut s = RoundTripTimeout::new(Some(Duration::from_secs(30)), None, inner);

        let mut count = 0;
        while let Some(item) = s.next().await {
            item.expect("responsive reads must not error");
            count += 1;
        }
        assert_eq!(count, 3);
    }

    #[tokio::test]
    async fn none_timeout_never_injects_a_deadline() {
        // A permanently pending inner stream with no bound must stay pending —
        // the outer guard elapsing proves no internal timeout fired.
        let inner: BoxStream<'static, crate::Result<ReceivedToken>> = stream::pending().boxed();
        let mut s = RoundTripTimeout::new(None, None, inner);

        let outcome = tokio::time::timeout(Duration::from_millis(100), s.next()).await;
        assert!(
            outcome.is_err(),
            "with no bound the stream must keep waiting, not time out"
        );
    }

    #[tokio::test]
    async fn slow_consumer_does_not_trip_the_timeout() {
        // The server answers each round-trip with a genuine `Pending` gap that
        // stays *under* the bound (so the timer really is armed and reset on
        // each delivery), but the consumer then idles far *longer* than the
        // bound between pulls. Because the timer only runs while a read is in
        // flight — never between the consumer's polls — this must NOT time out,
        // proving the bound measures server latency, not consumer pace. Using a
        // real slow server (not an always-ready `stream::iter`) means the
        // `Pending`/timer arm is actually exercised, so the test would fail if
        // the timer wrongly counted consumer idle time.
        let mut s = RoundTripTimeout::new(
            Some(Duration::from_millis(100)),
            None,
            slow_server(Duration::from_millis(30), 3),
        );

        for _ in 0..3 {
            s.next()
                .await
                .expect("item expected")
                .expect("a responsive server must not time out");
            // Idle far longer than the 100ms bound between consuming items.
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert!(s.next().await.is_none(), "stream should end cleanly");
    }

    // An inner stream whose every item is delivered only after a genuine
    // `Pending` gap of `gap`, driven by a real timer. Unlike `stream::iter`
    // (always immediately `Ready`), this forces `RoundTripTimeout` down its
    // `Pending` arm on every round-trip, so the lazy-create / reset-on-delivery
    // logic is actually exercised.
    fn slow_server(
        gap: Duration,
        count: usize,
    ) -> BoxStream<'static, crate::Result<ReceivedToken>> {
        stream::unfold(0usize, move |i| async move {
            if i >= count {
                return None;
            }
            tokio::time::sleep(gap).await;
            Some((Ok(token()), i + 1))
        })
        .boxed()
    }

    #[tokio::test]
    async fn bounds_each_round_trip_not_total_enumeration() {
        // Five genuine round-trips, each 50ms (well under the 200ms bound), for a
        // total enumeration of ~250ms — longer than the bound. A correct
        // per-round-trip timer resets on each delivery and never trips; a broken
        // one that measured total stream lifetime (delay created once, never
        // reset) would fire partway through. All five tokens must arrive.
        let mut s = RoundTripTimeout::new(
            Some(Duration::from_millis(200)),
            None,
            slow_server(Duration::from_millis(50), 5),
        );

        let mut count = 0;
        while let Some(item) = s.next().await {
            item.expect("no round-trip exceeds the bound, so none must time out");
            count += 1;
        }
        assert_eq!(count, 5, "all tokens must be delivered across genuine gaps");
    }

    #[tokio::test]
    async fn deadline_resets_after_delivery_then_a_later_stall_trips() {
        // One token arrives after a short gap (under the bound), then the server
        // goes silent forever. The first item must be delivered (proving the
        // pre-stall token survives), and the *next* poll must arm a fresh timer
        // and trip (proving the deadline re-arms after a delivery rather than
        // being consumed once).
        let inner = stream::unfold(0usize, |i| async move {
            match i {
                0 => {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    Some((Ok(token()), 1usize))
                }
                _ => std::future::pending().await,
            }
        })
        .boxed();
        let mut s = RoundTripTimeout::new(Some(Duration::from_millis(80)), None, inner);

        s.next()
            .await
            .expect("first token expected")
            .expect("the first round-trip is under the bound and must not time out");

        let err = s
            .next()
            .await
            .expect("a second item (the timeout error) is expected")
            .expect_err("the second, stalled round-trip must trip the re-armed deadline");
        assert!(is_timed_out(&err), "expected TimedOut, got: {err:?}");
    }

    #[tokio::test]
    async fn poison_flag_is_flipped_when_the_deadline_fires() {
        // The shared poison handle must be set when the timer fires, so the
        // owning connection can reject reuse.
        let poison = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let inner: BoxStream<'static, crate::Result<ReceivedToken>> = stream::pending().boxed();
        let mut s =
            RoundTripTimeout::new(Some(Duration::from_millis(50)), Some(poison.clone()), inner);

        assert!(!poison.load(std::sync::atomic::Ordering::Acquire));
        let err = s
            .next()
            .await
            .expect("a timeout error is expected")
            .expect_err("a stalled server must produce an error");
        assert!(is_timed_out(&err));
        assert!(
            poison.load(std::sync::atomic::Ordering::Acquire),
            "the poison flag must be set when the command timeout fires"
        );
    }

    #[tokio::test]
    async fn zero_duration_trips_on_the_first_stall() {
        // A zero-duration bound is a degenerate but valid setting: the first time
        // the server is not immediately ready, the deadline is already elapsed,
        // so the read fails fast rather than hanging.
        let inner: BoxStream<'static, crate::Result<ReceivedToken>> = stream::pending().boxed();
        let mut s = RoundTripTimeout::new(Some(Duration::ZERO), None, inner);

        let err = s
            .next()
            .await
            .expect("a timeout error is expected")
            .expect_err("a zero bound must trip on the first stall");
        assert!(is_timed_out(&err), "expected TimedOut, got: {err:?}");
    }
}
