use serde::{Deserialize, Serialize};

const BYTE_VALUES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteFrequency {
    pub byte: u8,
    pub count: usize,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ByteStatistics {
    pub total_bytes: usize,
    pub unique_bytes: usize,
    pub zero_bytes: usize,
    pub printable_bytes: usize,
    pub control_bytes: usize,
    pub minimum_byte: Option<u8>,
    pub maximum_byte: Option<u8>,
    pub mean_byte: f64,
    pub printable_ratio: f64,
    pub zero_ratio: f64,
    pub frequencies: Vec<ByteFrequency>,
}

impl ByteStatistics {
    pub fn frequency_of(&self, byte: u8) -> usize {
        self.frequencies
            .iter()
            .find(|entry| entry.byte == byte)
            .map(|entry| entry.count)
            .unwrap_or(0)
    }

    pub fn most_common(&self, limit: usize) -> Vec<ByteFrequency> {
        let mut frequencies = self.frequencies.clone();

        frequencies.sort_by(|a, b| {
            b.count.cmp(&a.count).then_with(|| a.byte.cmp(&b.byte))
        });

        frequencies.truncate(limit);
        frequencies
    }

    pub fn least_common(&self, limit: usize) -> Vec<ByteFrequency> {
        let mut frequencies = self.frequencies.clone();

        frequencies.sort_by(|a, b| {
            a.count.cmp(&b.count).then_with(|| a.byte.cmp(&b.byte))
        });

        frequencies.truncate(limit);
        frequencies
    }
}

pub fn analyze_byte_statistics(data: &[u8]) -> ByteStatistics {
    let mut counts = [0usize; BYTE_VALUES];
    let mut sum = 0u64;
    let mut zero_bytes = 0usize;
    let mut printable_bytes = 0usize;
    let mut control_bytes = 0usize;

    for &byte in data {
        counts[byte as usize] += 1;
        sum += byte as u64;

        if byte == 0 {
            zero_bytes += 1;
        }

        if (0x20..=0x7E).contains(&byte) {
            printable_bytes += 1;
        } else if byte < 0x20 || byte == 0x7F {
            control_bytes += 1;
        }
    }

    let frequencies: Vec<ByteFrequency> = counts
        .iter()
        .enumerate()
        .filter(|(_, count)| **count > 0)
        .map(|(byte, count)| ByteFrequency {
            byte: byte as u8,
            count: *count,
        })
        .collect();

    let total_bytes = data.len();

    let mean_byte = if total_bytes == 0 {
        0.0
    } else {
        sum as f64 / total_bytes as f64
    };

    ByteStatistics {
        total_bytes,
        unique_bytes: frequencies.len(),
        zero_bytes,
        printable_bytes,
        control_bytes,
        minimum_byte: data.iter().copied().min(),
        maximum_byte: data.iter().copied().max(),
        mean_byte,
        printable_ratio: ratio(printable_bytes, total_bytes),
        zero_ratio: ratio(zero_bytes, total_bytes),
        frequencies,
    }
}

fn ratio(count: usize, total: usize) -> f64 {
    if total == 0 {
        0.0
    } else {
        count as f64 / total as f64
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn analyzes_empty_input() {
        let stats = analyze_byte_statistics(&[]);

        assert_eq!(stats.total_bytes, 0);
        assert_eq!(stats.unique_bytes, 0);
        assert_eq!(stats.mean_byte, 0.0);
        assert_eq!(stats.printable_ratio, 0.0);
        assert!(stats.minimum_byte.is_none());
        assert!(stats.maximum_byte.is_none());
    }

    #[test]
    fn counts_byte_frequencies() {
        let stats = analyze_byte_statistics(&[0x41, 0x42, 0x41, 0x43, 0x41]);

        assert_eq!(stats.total_bytes, 5);
        assert_eq!(stats.unique_bytes, 3);
        assert_eq!(stats.frequency_of(0x41), 3);
        assert_eq!(stats.frequency_of(0x42), 1);
    }

    #[test]
    fn calculates_minimum_and_maximum() {
        let stats = analyze_byte_statistics(&[0x20, 0xFF, 0x10, 0x80]);

        assert_eq!(stats.minimum_byte, Some(0x10));
        assert_eq!(stats.maximum_byte, Some(0xFF));
    }

    #[test]
    fn calculates_mean_byte() {
        let stats = analyze_byte_statistics(&[10, 20, 30]);

        assert!((stats.mean_byte - 20.0).abs() < 1e-10);
    }

    #[test]
    fn calculates_printable_and_zero_ratios() {
        let stats = analyze_byte_statistics(&[0x00, 0x41, 0x42, 0x0A]);

        assert_eq!(stats.zero_bytes, 1);
        assert_eq!(stats.printable_bytes, 2);
        assert_eq!(stats.control_bytes, 2);
        assert!((stats.printable_ratio - 0.5).abs() < 1e-10);
        assert!((stats.zero_ratio - 0.25).abs() < 1e-10);
    }

    #[test]
    fn returns_most_common_bytes() {
        let stats = analyze_byte_statistics(&[1, 2, 1, 3, 1, 2]);

        let common = stats.most_common(2);

        assert_eq!(common.len(), 2);
        assert_eq!(common[0].byte, 1);
        assert_eq!(common[0].count, 3);
        assert_eq!(common[1].byte, 2);
    }

    #[test]
    fn returns_least_common_bytes() {
        let stats = analyze_byte_statistics(&[1, 2, 1, 3, 1, 2]);

        let rare = stats.least_common(1);

        assert_eq!(rare.len(), 1);
        assert_eq!(rare[0].byte, 3);
        assert_eq!(rare[0].count, 1);
    }

    #[test]
    fn frequency_of_absent_byte_is_zero() {
        let stats = analyze_byte_statistics(&[1, 2, 3]);

        assert_eq!(stats.frequency_of(0xFF), 0);
    }

    #[test]
    fn limits_frequency_results() {
        let stats = analyze_byte_statistics(&[1, 2, 3, 4]);

        assert_eq!(stats.most_common(2).len(), 2);
        assert_eq!(stats.most_common(0).len(), 0);
    }
}
