use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffRange {
    pub start: usize,
    pub end: usize,
}

impl DiffRange {
    pub fn len(&self) -> usize {
        self.end - self.start
    }

    pub fn is_empty(&self) -> bool {
        self.start == self.end
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteDifference {
    pub offset: usize,
    pub left: Option<u8>,
    pub right: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteDiffResult {
    pub left_size: usize,
    pub right_size: usize,
    pub common_prefix_length: usize,
    pub common_suffix_length: usize,
    pub changed_byte_count: usize,
    pub ranges: Vec<DiffRange>,
    pub differences: Vec<ByteDifference>,
}

impl ByteDiffResult {
    pub fn is_identical(&self) -> bool {
        self.changed_byte_count == 0
            && self.left_size == self.right_size
    }

    pub fn length_delta(&self) -> i128 {
        self.right_size as i128 - self.left_size as i128
    }
}

pub fn compare_bytes(left: &[u8], right: &[u8]) -> ByteDiffResult {
    let common_length = left.len().min(right.len());

    let mut common_prefix_length = 0;

    while common_prefix_length < common_length
        && left[common_prefix_length] == right[common_prefix_length]
    {
        common_prefix_length += 1;
    }

    let mut common_suffix_length = 0;

    while common_suffix_length < common_length - common_prefix_length {
        let left_index = left.len() - 1 - common_suffix_length;
        let right_index = right.len() - 1 - common_suffix_length;

        if left[left_index] != right[right_index] {
            break;
        }

        common_suffix_length += 1;
    }

    let comparison_length = left.len().max(right.len());

    let mut differences = Vec::new();
    let mut ranges = Vec::new();
    let mut range_start: Option<usize> = None;

    for offset in 0..comparison_length {
        let left_byte = left.get(offset).copied();
        let right_byte = right.get(offset).copied();

        if left_byte != right_byte {
            differences.push(ByteDifference {
                offset,
                left: left_byte,
                right: right_byte,
            });

            if range_start.is_none() {
                range_start = Some(offset);
            }
        } else if let Some(start) = range_start.take() {
            ranges.push(DiffRange {
                start,
                end: offset,
            });
        }
    }

    if let Some(start) = range_start {
        ranges.push(DiffRange {
            start,
            end: comparison_length,
        });
    }

    ByteDiffResult {
        left_size: left.len(),
        right_size: right.len(),
        common_prefix_length,
        common_suffix_length,
        changed_byte_count: differences.len(),
        ranges,
        differences,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_buffers_have_no_differences() {
        let result = compare_bytes(b"binary", b"binary");

        assert!(result.is_identical());
        assert_eq!(result.changed_byte_count, 0);
        assert!(result.ranges.is_empty());
    }

    #[test]
    fn detects_single_byte_difference() {
        let result = compare_bytes(
            &[0x10, 0x20, 0x30],
            &[0x10, 0xFF, 0x30],
        );

        assert_eq!(result.changed_byte_count, 1);
        assert_eq!(
            result.ranges,
            vec![DiffRange { start: 1, end: 2 }]
        );
        assert_eq!(result.differences[0].left, Some(0x20));
        assert_eq!(result.differences[0].right, Some(0xFF));
    }

    #[test]
    fn groups_contiguous_differences() {
        let result = compare_bytes(
            &[1, 2, 3, 4, 5, 6],
            &[1, 9, 8, 4, 7, 6],
        );

        assert_eq!(
            result.ranges,
            vec![
                DiffRange { start: 1, end: 3 },
                DiffRange { start: 4, end: 5 },
            ]
        );
    }

    #[test]
    fn detects_appended_bytes() {
        let result = compare_bytes(
            &[1, 2, 3],
            &[1, 2, 3, 4, 5],
        );

        assert_eq!(result.changed_byte_count, 2);
        assert_eq!(result.length_delta(), 2);
        assert_eq!(
            result.ranges,
            vec![DiffRange { start: 3, end: 5 }]
        );
        assert_eq!(result.differences[0].left, None);
        assert_eq!(result.differences[0].right, Some(4));
    }

    #[test]
    fn detects_removed_bytes() {
        let result = compare_bytes(
            &[1, 2, 3, 4],
            &[1, 2],
        );

        assert_eq!(result.length_delta(), -2);
        assert_eq!(result.changed_byte_count, 2);
        assert_eq!(result.differences[2].left, Some(3));
        assert_eq!(result.differences[2].right, None);
    }

    #[test]
    fn calculates_common_prefix_and_suffix() {
        let result = compare_bytes(
            b"ABCDXY",
            b"ABZZXY",
        );

        assert_eq!(result.common_prefix_length, 2);
        assert_eq!(result.common_suffix_length, 2);
    }

    #[test]
    fn handles_empty_buffers() {
        let result = compare_bytes(&[], &[]);

        assert!(result.is_identical());
        assert_eq!(result.left_size, 0);
        assert_eq!(result.right_size, 0);
        assert!(result.differences.is_empty());
    }

    #[test]
    fn diff_range_length_is_correct() {
        let range = DiffRange {
            start: 4,
            end: 10,
        };

        assert_eq!(range.len(), 6);
        assert!(!range.is_empty());
    }
}
