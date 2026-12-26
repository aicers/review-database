use thiserror::Error;

/// A refusal of a write, or of a read by key, that the caller's arguments
/// cause, rather than a failure or damage of the database.
///
/// It is returned inside an [`anyhow::Error`], also under a context, so that
/// a caller can `downcast_ref` it. An error without it is a failure of the
/// database, a stored row that cannot be read, a damaged index, or a refusal
/// that has a type of its own or none.
///
/// The variants hold nothing. Many names are unique over all customers, so
/// the entry that has a name may belong to a customer the caller must not
/// see: neither a variant nor its text says whose entry it is, which ID it
/// has or what it holds.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
pub enum EntryError {
    /// Another entry has the key to insert or to change to.
    #[error("key already exists")]
    Taken,
    /// The key is empty.
    #[error("key shouldn't be empty")]
    Empty,
    /// The stored entry is not the one the caller read.
    #[error("entry changed")]
    Changed,
    /// No entry has the key or the ID.
    #[error("no such entry")]
    NotFound,
}

impl EntryError {
    /// Returns the refusal as an error that reads `text`.
    ///
    /// `text` is a literal, so that it cannot hold a key, an ID or a value.
    pub(crate) fn reading(self, text: &'static str) -> anyhow::Error {
        anyhow::Error::new(self).context(text)
    }

    /// Returns `error` with its texts and without the refusal in it, if it
    /// has one.
    ///
    /// This is for a write whose key or ID does not come from the caller but
    /// from another stored row: a refusal of it says that the tables do not
    /// agree with each other, and nothing the caller sent is wrong.
    pub(crate) fn untyped(error: anyhow::Error) -> anyhow::Error {
        if !error.is::<Self>() {
            return error;
        }
        let mut texts: Vec<_> = error.chain().map(ToString::to_string).collect();
        let innermost = texts.pop().unwrap_or_default();
        texts
            .into_iter()
            .rev()
            .fold(anyhow::Error::msg(innermost), anyhow::Error::context)
    }

    /// Repeats `operation`, which reads an entry and then updates it, as long
    /// as the update finds the entry changed or gone.
    ///
    /// The caller of such an operation gives no old entry, so these two
    /// refusals only say that somebody else wrote between the read and the
    /// update, and the next read sees what they wrote.
    pub(crate) fn retry_stale<T>(
        mut operation: impl FnMut() -> anyhow::Result<T>,
    ) -> anyhow::Result<T> {
        loop {
            match operation() {
                Err(error)
                    if matches!(error.downcast_ref(), Some(Self::Changed | Self::NotFound)) => {}
                result => return result,
            }
        }
    }
}

#[cfg(test)]
mod tests;
