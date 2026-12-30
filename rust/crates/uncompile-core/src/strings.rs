//! Bounded printable string extraction from binary data.

/// Encoding detected during extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StringEncoding {
    Ascii,
    Utf8,
    Utf16Le,
    Utf16Be,
}

/// An extracted string and its original file location.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedString {
    /// Decoded string value.
    pub value: String,

    /// Original byte offset.
    pub offset: u64,

    /// Number of bytes occupied by the encoded string.
    pub byte_length: usize,

    /// Detected encoding.
    pub encoding: StringEncoding,
}

/// Extraction configuration.
#[derive(Debug, Clone, Copy)]
pub struct StringExtractionConfig {
    /// Minimum number of decoded characters.
    pub min_length: usize,

    /// Maximum number of decoded characters.
    pub max_length: usize,

    /// Maximum number of returned strings.
    pub max_strings: usize,

    /// Whether to extract UTF-8 strings.
    pub extract_utf8: bool,

    /// Whether to extract UTF-16 strings.
    pub extract_utf16: bool,
}

impl Default for StringExtractionConfig {
    fn default() -> Self {
        Self {
            min_length: 4,
            max_length: 4096,
            max_strings: 100_000,
            extract_utf8: true,
            extract_utf16: true,
        }
    }
}

/// Extracts printable strings from binary data.
///
/// The returned offsets refer to the original input buffer.
/// UTF-16 strings are scanned on both byte alignments.
pub fn extract_strings(
    data: &[u8],
    config: &StringExtractionConfig,
) -> Vec<ExtractedString> {
    if config.min_length == 0
        || config.max_length == 0
        || config.max_strings == 0
        || config.min_length > config.max_length
    {
        return Vec::new();
    }

    let mut results = Vec::new();

    extract_ascii(data, config, &mut results);

    if config.extract_utf8 && results.len() < config.max_strings {
        extract_utf8(data, config, &mut results);
    }

    if config.extract_utf16 && results.len() < config.max_strings {
        extract_utf16(data, config, &mut results);
    }

    results.sort_by_key(|item| item.offset);
    results.truncate(config.max_strings);
    results
}

fn extract_ascii(
    data: &[u8],
    config: &StringExtractionConfig,
    output: &mut Vec<ExtractedString>,
) {
    let mut start = None;

    for index in 0..=data.len() {
        let printable = data
            .get(index)
            .is_some_and(|byte| (0x20..=0x7E).contains(byte));

        if printable {
            start.get_or_insert(index);
        } else if let Some(begin) = start.take() {
            let length = index - begin;

            if length >= config.min_length && length <= config.max_length {
                if let Ok(value) = std::str::from_utf8(&data[begin..index]) {
                    output.push(ExtractedString {
                        value: value.to_owned(),
                        offset: begin as u64,
                        byte_length: length,
                        encoding: StringEncoding::Ascii,
                    });
                }
            }

            if output.len() >= config.max_strings {
                return;
            }
        }
    }
}

fn extract_utf8(
    data: &[u8],
    config: &StringExtractionConfig,
    output: &mut Vec<ExtractedString>,
) {
    let mut index = 0;

    while index < data.len() && output.len() < config.max_strings {
        if !data[index].is_ascii() && data[index] != 0 {
            let start = index;

            while index < data.len()
                && data[index] != 0
                && !data[index].is_ascii()
            {
                index += 1;
            }

            let bytes = &data[start..index];

            if bytes.len() >= config.min_length
                && bytes.len() <= config.max_length
            {
                if let Ok(value) = std::str::from_utf8(bytes) {
                    if value.chars().count() >= config.min_length
                        && value.chars().count() <= config.max_length
                        && value.chars().all(|c| !c.is_control())
                    {
                        output.push(ExtractedString {
                            value: value.to_owned(),
                            offset: start as u64,
                            byte_length: bytes.len(),
                            encoding: StringEncoding::Utf8,
                        });
                    }
                }
            }
        }

        index += 1;
    }
}

fn extract_utf16(
    data: &[u8],
    config: &StringExtractionConfig,
    output: &mut Vec<ExtractedString>,
) {
    for alignment in 0..2 {
        let mut index = alignment;

        while index + 1 < data.len() && output.len() < config.max_strings {
            let start = index;
            let mut units = Vec::new();

            loop {
                if index + 1 >= data.len() {
                    break;
                }

                let pair = [data[index], data[index + 1]];
                let unit = u16::from_le_bytes(pair);

                if unit == 0 {
                    break;
                }

                let printable = (0x20..=0x7E).contains(&unit)
                    || (0xA0..=0xD7FF).contains(&unit)
                    || (0xE000..=0xFFFD).contains(&unit);

                if !printable || units.len() >= config.max_length {
                    break;
                }

                units.push(unit);
                index += 2;
            }

            if units.len() >= config.min_length
                && units.len() <= config.max_length
            {
                if let Ok(value) = String::from_utf16(&units) {
                    if !value.chars().any(char::is_control) {
                        output.push(ExtractedString {
                            value,
                            offset: start as u64,
                            byte_length: units.len() * 2,
                            encoding: StringEncoding::Utf16Le,
                        });
                    }
                }
            }

            index = start.saturating_add(2);
        }
    }

    // Big-endian UTF-16 scan.
    let mut index = 0;

    while index + 1 < data.len() && output.len() < config.max_strings {
        let start = index;
        let mut units = Vec::new();

        loop {
            if index + 1 >= data.len() {
                break;
            }

            let unit = u16::from_be_bytes([data[index], data[index + 1]]);

            if unit == 0 {
                break;
            }

            let printable = (0x20..=0x7E).contains(&unit)
                || (0xA0..=0xD7FF).contains(&unit)
                || (0xE000..=0xFFFD).contains(&unit);

            if !printable || units.len() >= config.max_length {
                break;
            }

            units.push(unit);
            index += 2;
        }

        if units.len() >= config.min_length {
            if let Ok(value) = String::from_utf16(&units) {
                if !value.chars().any(char::is_control) {
                    output.push(ExtractedString {
                        value,
                        offset: start as u64,
                        byte_length: units.len() * 2,
                        encoding: StringEncoding::Utf16Be,
                    });
                }
            }
        }

        index = start.saturating_add(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> StringExtractionConfig {
        StringExtractionConfig {
            min_length: 4,
            max_length: 128,
            max_strings: 100,
            extract_utf8: true,
            extract_utf16: true,
        }
    }

    #[test]
    fn extracts_ascii() {
        let result = extract_strings(b"\0Hello World!\0", &config());

        assert!(result.iter().any(|item| {
            item.value == "Hello World!"
                && item.offset == 1
                && item.encoding == StringEncoding::Ascii
        }));
    }

    #[test]
    fn extracts_utf8() {
        let data = " café ".as_bytes();
        let result = extract_strings(data, &config());

        assert!(result.iter().any(|item| {
            item.value == " café "
                && item.encoding == StringEncoding::Utf8
        }));
    }

    #[test]
    fn extracts_utf16_le() {
        let mut data = Vec::new();

        for unit in "Hello".encode_utf16() {
            data.extend_from_slice(&unit.to_le_bytes());
        }

        data.extend_from_slice(&[0, 0]);

        let result = extract_strings(&data, &config());

        assert!(result.iter().any(|item| {
            item.value == "Hello"
                && item.encoding == StringEncoding::Utf16Le
        }));
    }

    #[test]
    fn extracts_utf16_be() {
        let mut data = Vec::new();

        for unit in "World".encode_utf16() {
            data.extend_from_slice(&unit.to_be_bytes());
        }

        data.extend_from_slice(&[0, 0]);

        let result = extract_strings(&data, &config());

        assert!(result.iter().any(|item| {
            item.value == "World"
                && item.encoding == StringEncoding::Utf16Be
        }));
    }

    #[test]
    fn respects_minimum_length() {
        let result = extract_strings(b"abc\0", &config());

        assert!(!result.iter().any(|item| item.value == "abc"));
    }

    #[test]
    fn respects_result_limit() {
        let cfg = StringExtractionConfig {
            max_strings: 1,
            ..config()
        };

        let result = extract_strings(
            b"First string\0Second string\0Third string\0",
            &cfg,
        );

        assert!(result.len() <= 1);
    }

    #[test]
    fn handles_empty_input() {
        assert!(extract_strings(&[], &config()).is_empty());
    }

    #[test]
    fn rejects_invalid_configuration() {
        let cfg = StringExtractionConfig {
            min_length: 10,
            max_length: 2,
            ..config()
        };

        assert!(extract_strings(b"Some input", &cfg).is_empty());
    }
}
