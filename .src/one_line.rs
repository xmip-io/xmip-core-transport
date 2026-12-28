//! The one rule of a line protocol: what is written into one of its
//! commands ends no line. A name, a mailbox or a subject a sender chose
//! that carries a line end would start a command of the sender's own on
//! Xmip's logged-in session, and a NUL ends the text early at a server
//! that reads it as C does. A technology whose commands are lines — FTP,
//! SMTP, POP3, NATS — holds each to [`one_line`] before a byte of it goes
//! out, and a file's name is held to it whatever the technology
//! ([`crate::file_name`]).

use crate::error::{Result, TransportError};

/// Whether `text` holds a CR, an LF or a NUL.
#[must_use]
pub fn ends_a_line(text: &[u8]) -> bool {
    text.iter().any(|byte| matches!(byte, b'\r' | b'\n' | 0))
}

/// `text`, written into `what`, held to one line. What it says is not
/// repeated: a login's line carries a secret.
///
/// # Errors
/// Where it holds a CR, an LF or a NUL — permanently: asking again writes
/// it no differently.
pub fn one_line(text: &[u8], what: &str) -> Result<()> {
    if ends_a_line(text) {
        return Err(TransportError::permanent(format!(
            "{what} holds a line end or a NUL, which would end it early: it is not sent"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_line_end_or_a_nul_is_refused_for_good_and_never_repeated() {
        for text in ["a\r\nDELE orders.edi", "a\nb", "a\rb", "a\0b"] {
            let refused = one_line(text.as_bytes(), "an FTP command").expect_err(text);
            assert!(!refused.retryable);
            assert!(!refused.message.contains("DELE"), "{refused}");
        }
        one_line("RETR order 7\t.edi".as_bytes(), "an FTP command").expect("one line");
    }
}
