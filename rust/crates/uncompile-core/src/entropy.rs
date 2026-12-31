use serde::{Deserialize, Serialize};
use thiserror::Error;

const BYTE_VALUES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct EntropyResult {
    pub entropy: f64,
    pub sample_size: usize,
    pub normalized_entropy: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyWindow {
    pub offset: usize,
    pub length: usize,
    pub result: EntropyResult,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum EntropyError {
    #[error("window size must be greater than zero")]
    ZeroWindowSize,

    #[error("window step must be greater than zero")]
    ZeroWindowStep,
}

pub fn calculate_entropy(data: &[u8]) -> EntropyResult {
    if data.is_empty() {
        return EntropyResult {
            entropy: 0.0,
            sample_size: 0,
            normalized_entropy: 0.0,
        };
    }

    let mut frequencies = [0usize; BYTE_VALUES];

    for &byte in data {
        frequencies[byte as usize] += 1;
    }

    let total = data.len() as f64;

    let entropy = frequencies
        .iter()
        .filter(|&&count| count > 0)
        .map(|&count| {
            let probability = count as f64 / total;
            -probability * probability.log2()
        })
        .sum::<f64>();

    EntropyResult {
        entropy,
        sample_size: data.len(),
        normalized_entropy: entropy / 8.0,
    }
}

pub fn calculate_sliding_entropy(
    data: &[u8],
    window_size: usize,
    step: usize,
) -> Result<Vec<EntropyWindow>, EntropyError> {
    if window_size == 0 {
        return Err(EntropyError::ZeroWindowSize);
    }

    if step == 0 {
        return Err(EntropyError::ZeroWindowStep);
    }

    if data.len() < window_size {
        return Ok(Vec::new());
    }

    let mut windows = Vec::new();
    let mut offset = 0usize;

    while offset
        .checked_add(window_size)
        .is_some_and(|end| end <= data.len())
    {
        let slice = &data[offset..offset + window_size];

        windows.push(EntropyWindow {
            offset,
            length: window_size,
            result: calculate_entropy(slice),
        });

        offset = offset.saturating_add(step);
    }

    Ok(windows)
}

pub fn is_high_entropy(result: &EntropyResult, threshold: f64) -> bool {
    result.normalized_entropy >= threshold.clamp(0.0, 1.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_data_has_zero_entropy() {
        let result = calculate_entropy(&[]);

        assert_eq!(result.entropy, 0.0);
        assert_eq!(result.sample_size, 0);
        assert_eq!(result.normalized_entropy, 0.0);
    }

    #[test]
    fn identical_bytes_have_zero_entropy() {
        let result = calculate_entropy(&[0xAA; 128]);

        assert_eq!(result.entropy, 0.0);
        assert_eq!(result.normalized_entropy, 0.0);
    }

    #[test]
    fn two_equally_frequent_values_have_one_bit_entropy() {
        let result = calculate_entropy(&[0x00, 0xFF]);

        assert!((result.entropy - 1.0).abs() < 1e-10);
        assert!((result.normalized_entropy - 0.125).abs() < 1e-10);
    }

    #[test]
    fn all_byte_values_have_eight_bits_entropy() {
        let data: Vec<u8> = (0..=255).collect();
        let result = calculate_entropy(&data);

        assert!((result.entropy - 8.0).abs() < 1e-10);
        assert!((result.normalized_entropy - 1.0).abs() < 1e-10);
    }

    #[test]
    fn calculates_sliding_windows() {
        let data = [0x00, 0x00, 0xFF, 0xFF, 0x00, 0x00];

        let windows = calculate_sliding_entropy(&data, 2, 2).unwrap();

        assert_eq!(windows.len(), 3);
        assert_eq!(windows[0].offset, 0);
        assert_eq!(windows[1].offset, 2);
        assert_eq!(windows[2].offset, 4);
        assert_eq!(windows[0].result.entropy, 0.0);
        assert_eq!(windows[1].result.entropy, 0.0);
    }

    #[test]
    fn rejects_zero_window_size() {
        assert_eq!(
            calculate_sliding_entropy(&[1, 2, 3], 0, 1),
            Err(EntropyError::ZeroWindowSize)
        );
    }

    #[test]
    fn rejects_zero_step() {
        assert_eq!(
            calculate_sliding_entropy(&[1, 2, 3], 2, 0),
            Err(EntropyError::ZeroWindowStep)
        );
    }

    #[test]
    fn returns_no_windows_for_short_input() {
        let windows = calculate_sliding_entropy(&[1, 2], 3, 1).unwrap();

        assert!(windows.is_empty());
    }

    #[test]
    fn detects_high_entropy() {
        let data: Vec<u8> = (0..=255).collect();
        let result = calculate_entropy(&data);

        assert!(is_high_entropy(&result, 0.95));
        assert!(!is_high_entropy(&calculate_entropy(&[0; 256]), 0.5));
    }
}
