use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HexDumpConfig {
    pub bytes_per_row: usize,
    pub show_ascii: bool,
    pub uppercase: bool,
    pub show_header: bool,
    pub offset_width: usize,
    pub group_size: usize,
}

impl Default for HexDumpConfig {
    fn default() -> Self {
        Self {
            bytes_per_row: 16,
            show_ascii: true,
            uppercase: true,
            show_header: true,
            offset_width: 8,
            group_size: 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HexDumpError {
    ZeroBytesPerRow,
    ZeroOffsetWidth,
}

impl std::fmt::Display for HexDumpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ZeroBytesPerRow => {
                write!(f, "bytes per row must be greater than zero")
            }
            Self::ZeroOffsetWidth => {
                write!(f, "offset width must be greater than zero")
            }
        }
    }
}

impl std::error::Error for HexDumpError {}

pub struct HexDumpFormatter {
    config: HexDumpConfig,
}

impl HexDumpFormatter {
    pub fn new(config: HexDumpConfig) -> Result<Self, HexDumpError> {
        if config.bytes_per_row == 0 {
            return Err(HexDumpError::ZeroBytesPerRow);
        }

        if config.offset_width == 0 {
            return Err(HexDumpError::ZeroOffsetWidth);
        }

        Ok(Self { config })
    }

    pub fn config(&self) -> &HexDumpConfig {
        &self.config
    }

    pub fn format(&self, data: &[u8]) -> String {
        let mut output = String::new();

        let digits = if self.config.uppercase {
            "0123456789ABCDEF"
        } else {
            "0123456789abcdef"
        };

        if self.config.show_header {
            let _ = write!(
                output,
                "{:>width$}  ",
                "OFFSET",
                width = self.config.offset_width
            );

            for index in 0..self.config.bytes_per_row {
                if self.config.group_size > 0
                    && index > 0
                    && index % self.config.group_size == 0
                {
                    output.push(' ');
                }

                let _ = write!(output, "{:02} ", index);
            }

            if self.config.show_ascii {
                output.push_str(" ASCII");
            }

            output.push('\n');
        }

        for (row_index, chunk) in data.chunks(self.config.bytes_per_row).enumerate() {
            let offset = row_index * self.config.bytes_per_row;

            let _ = write!(
                output,
                "{:0width$X}  ",
                offset,
                width = self.config.offset_width
            );

            for index in 0..self.config.bytes_per_row {
                if self.config.group_size > 0
                    && index > 0
                    && index % self.config.group_size == 0
                {
                    output.push(' ');
                }

                if let Some(&byte) = chunk.get(index) {
                    output.push(digits[(byte >> 4) as usize] as char);
                    output.push(digits[(byte & 0x0F) as usize] as char);
                    output.push(' ');
                } else {
                    output.push_str("   ");
                }
            }

            if self.config.show_ascii {
                output.push(' ');
                output.push('|');

                for &byte in chunk {
                    let character = if (0x20..=0x7E).contains(&byte) {
                        byte as char
                    } else {
                        '.'
                    };

                    output.push(character);
                }

                output.push('|');
            }

            output.push('\n');
        }

        output
    }
}

impl Default for HexDumpFormatter {
    fn default() -> Self {
        Self::new(HexDumpConfig::default())
            .expect("default configuration is valid")
    }
}

pub fn format_hex_dump(data: &[u8]) -> String {
    HexDumpFormatter::default().format(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_basic_hex_dump() {
        let formatter = HexDumpFormatter::default();
        let output = formatter.format(&[0x41, 0x42, 0x43]);

        assert!(output.contains("00000000"));
        assert!(output.contains("41 42 43"));
        assert!(output.contains("|ABC|"));
    }

    #[test]
    fn formats_non_printable_bytes() {
        let output = format_hex_dump(&[0x00, 0x1F, 0x20, 0x7E, 0xFF]);

        assert!(output.contains("|.. ~.|"));
    }

    #[test]
    fn supports_lowercase_hex() {
        let formatter = HexDumpFormatter::new(HexDumpConfig {
            uppercase: false,
            ..HexDumpConfig::default()
        })
        .unwrap();

        let output = formatter.format(&[0xAB, 0xCD]);

        assert!(output.contains("ab cd"));
    }

    #[test]
    fn supports_custom_row_width() {
        let formatter = HexDumpFormatter::new(HexDumpConfig {
            bytes_per_row: 4,
            ..HexDumpConfig::default()
        })
        .unwrap();

        let output = formatter.format(&[1, 2, 3, 4, 5]);

        assert!(output.contains("00000000"));
        assert!(output.contains("00000004"));
    }

    #[test]
    fn supports_disabled_ascii() {
        let formatter = HexDumpFormatter::new(HexDumpConfig {
            show_ascii: false,
            ..HexDumpConfig::default()
        })
        .unwrap();

        let output = formatter.format(&[0x41]);

        assert!(!output.contains("ASCII"));
        assert!(!output.contains("|A|"));
    }

    #[test]
    fn rejects_zero_row_width() {
        let result = HexDumpFormatter::new(HexDumpConfig {
            bytes_per_row: 0,
            ..HexDumpConfig::default()
        });

        assert_eq!(result.unwrap_err(), HexDumpError::ZeroBytesPerRow);
    }

    #[test]
    fn rejects_zero_offset_width() {
        let result = HexDumpFormatter::new(HexDumpConfig {
            offset_width: 0,
            ..HexDumpConfig::default()
        });

        assert_eq!(result.unwrap_err(), HexDumpError::ZeroOffsetWidth);
    }

    #[test]
    fn handles_empty_data() {
        let output = format_hex_dump(&[]);

        assert!(output.contains("OFFSET"));
        assert!(!output.contains("00000000"));
    }
}
