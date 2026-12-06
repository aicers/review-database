use anyhow::{Context, Result};

const SEGMENT_LEN: usize = size_of::<u32>();

/// Appends a big-endian byte length followed by the segment's UTF-8 bytes.
///
/// The prefix keeps composite keys unambiguous and fixes the segment format
/// shared by the allocation keys, attempt indexes, and install-intent transcript.
pub(super) fn push_segment(key: &mut Vec<u8>, segment: &str, segment_context: &str) -> Result<()> {
    let len =
        u32::try_from(segment.len()).with_context(|| format!("{segment_context} is too long"))?;
    key.extend_from_slice(&len.to_be_bytes());
    key.extend_from_slice(segment.as_bytes());
    Ok(())
}

/// Reads one segment written by [`push_segment`] and returns the remaining bytes.
pub(super) fn take_segment<'a>(bytes: &'a [u8], key_context: &str) -> Result<(String, &'a [u8])> {
    let len = bytes
        .get(..SEGMENT_LEN)
        .and_then(|len| <[u8; SEGMENT_LEN]>::try_from(len).ok())
        .with_context(|| format!("{key_context} is missing a segment length"))?;
    let len = usize::try_from(u32::from_be_bytes(len))
        .with_context(|| format!("{key_context} segment is too long"))?;
    let end = SEGMENT_LEN
        .checked_add(len)
        .with_context(|| format!("{key_context} segment is too long"))?;
    let segment = bytes
        .get(SEGMENT_LEN..end)
        .with_context(|| format!("{key_context} segment runs past its end"))?;
    let segment = std::str::from_utf8(segment)
        .with_context(|| format!("{key_context} segment is not valid UTF-8"))?;
    Ok((segment.to_string(), &bytes[end..]))
}
