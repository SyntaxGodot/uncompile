//! Assemble virtual memory images from binary segments.

use crate::address::{VirtualAddress};
use crate::memory_image::{
    MemoryImage,
    MemoryImageConfig,
    MemoryImageError,
};
use crate::segments::{BinarySegment, SegmentTable};
use serde::{Deserialize, Serialize};

/// Image builder configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImageBuilderConfig {
    pub maximum_image_size: u64,
    pub require_non_empty_segments: bool,
}

impl Default for ImageBuilderConfig {
    fn default() -> Self {
        Self {
            maximum_image_size: 512 * 1024 * 1024,
            require_non_empty_segments: true,
        }
    }
}

/// Errors generated while building an image.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageBuilderError {
    #[error("no segments were provided")]
    EmptySegmentList,

    #[error("segment has invalid memory boundaries")]
    InvalidSegmentRange,

    #[error("segment file data is missing")]
    MissingSegmentData,

    #[error("segment file data is too small")]
    InsufficientSegmentData,

    #[error("segments overlap: {0}")]
    OverlappingSegments(String),

    #[error("image size exceeds configured maximum")]
    ImageSizeExceeded,

    #[error("memory image construction failed: {0}")]
    MemoryImage(String),
}

impl From<MemoryImageError> for ImageBuilderError {
    fn from(error: MemoryImageError) -> Self {
        Self::MemoryImage(error.to_string())
    }
}

/// A segment and its corresponding file-backed bytes.
#[derive(Debug, Clone)]
pub struct SegmentInput {
    pub segment: BinarySegment,
    pub data: Vec<u8>,
}

/// Result of image construction.
#[derive(Debug, Clone)]
pub struct ImageBuildResult {
    pub image: MemoryImage,
    pub base_address: VirtualAddress,
    pub image_size: u64,
    pub loaded_segments: usize,
    pub zero_filled_bytes: u64,
}

/// Virtual image builder.
#[derive(Debug, Clone)]
pub struct ImageBuilder {
    config: ImageBuilderConfig,
}

impl Default for ImageBuilder {
    fn default() -> Self {
        Self::new(ImageBuilderConfig::default())
    }
}

impl ImageBuilder {
    pub fn new(config: ImageBuilderConfig) -> Self {
        Self { config }
    }

    pub fn config(&self) -> ImageBuilderConfig {
        self.config
    }

    /// Builds a memory image from supplied segment inputs.
    pub fn build(
        &self,
        inputs: &[SegmentInput],
    ) -> Result<ImageBuildResult, ImageBuilderError> {
        if inputs.is_empty() && self.config.require_non_empty_segments {
            return Err(ImageBuilderError::EmptySegmentList);
        }

        if inputs.is_empty() {
            return Ok(ImageBuildResult {
                image: MemoryImage::new(MemoryImageConfig::new(
                    VirtualAddress(0),
                    0,
                    self.config.maximum_image_size,
                ))?,
                base_address: VirtualAddress(0),
                image_size: 0,
                loaded_segments: 0,
                zero_filled_bytes: 0,
            });
        }

        let mut table = SegmentTable::new();

        for input in inputs {
            table.add(input.segment.clone())
                .map_err(|error| {
                    ImageBuilderError::OverlappingSegments(error.to_string())
                })?;

            if input.data.len() < input.segment.file_size as usize {
                return Err(ImageBuilderError::InsufficientSegmentData);
            }
        }

        let base = inputs
            .iter()
            .map(|input| input.segment.virtual_address.0)
            .min()
            .ok_or(ImageBuilderError::InvalidSegmentRange)?;

        let end = inputs
            .iter()
            .map(|input| input.segment.virtual_end_exclusive())
            .collect::<Option<Vec<_>>>()
            .ok_or(ImageBuilderError::InvalidSegmentRange)?
            .into_iter()
            .max()
            .ok_or(ImageBuilderError::InvalidSegmentRange)?;

        let size = end
            .checked_sub(base)
            .ok_or(ImageBuilderError::InvalidSegmentRange)?;

        if size > self.config.maximum_image_size {
            return Err(ImageBuilderError::ImageSizeExceeded);
        }

        let mut image = MemoryImage::new(MemoryImageConfig::new(
            VirtualAddress(base),
            size,
            self.config.maximum_image_size,
        ))?;

        let mut zero_filled_bytes = 0u64;

        for input in inputs {
            image.load_segment(&input.segment, &input.data)?;

            zero_filled_bytes = zero_filled_bytes
                .checked_add(input.segment.zero_fill_size())
                .ok_or(ImageBuilderError::InvalidSegmentRange)?;
        }

        Ok(ImageBuildResult {
            image,
            base_address: VirtualAddress(base),
            image_size: size,
            loaded_segments: inputs.len(),
            zero_filled_bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::address::FileOffset;
    use crate::segments::SegmentKind;
    use crate::virtual_memory::MemoryPermissions;

    fn input(
        name: &str,
        address: u64,
        file_size: u64,
        memory_size: u64,
        bytes: Vec<u8>,
    ) -> SegmentInput {
        SegmentInput {
            segment: BinarySegment::new(
                name,
                SegmentKind::Load,
                FileOffset(0),
                file_size,
                VirtualAddress(address),
                memory_size,
                MemoryPermissions::READ_EXECUTE,
                0,
            ).unwrap(),
            data: bytes,
        }
    }

    #[test]
    fn builds_single_segment_image() {
        let builder = ImageBuilder::default();

        let inputs = vec![
            input(".text", 0x400000, 4, 8, vec![1, 2, 3, 4]),
        ];

        let result = builder.build(&inputs).unwrap();

        assert_eq!(result.base_address, VirtualAddress(0x400000));
        assert_eq!(result.image_size, 8);
        assert_eq!(result.loaded_segments, 1);
        assert_eq!(result.zero_filled_bytes, 4);
    }

    #[test]
    fn builds_multiple_segments() {
        let builder = ImageBuilder::default();

        let inputs = vec![
            input(".text", 0x400000, 4, 4, vec![1, 2, 3, 4]),
            input(".data", 0x402000, 3, 8, vec![5, 6, 7]),
        ];

        let result = builder.build(&inputs).unwrap();

        assert_eq!(result.base_address, VirtualAddress(0x400000));
        assert_eq!(result.image_size, 0x2008);
        assert_eq!(result.loaded_segments, 2);
        assert_eq!(result.zero_filled_bytes, 5);

        assert_eq!(
            result.image.read(VirtualAddress(0x400000), 4).unwrap(),
            &[1, 2, 3, 4]
        );

        assert_eq!(
            result.image.read(VirtualAddress(0x402000), 8).unwrap(),
            &[5, 6, 7, 0, 0, 0, 0, 0]
        );
    }

    #[test]
    fn rejects_empty_input() {
        let builder = ImageBuilder::default();

        assert_eq!(
            builder.build(&[]).unwrap_err(),
            ImageBuilderError::EmptySegmentList
        );
    }

    #[test]
    fn supports_empty_input_when_configured() {
        let builder = ImageBuilder::new(ImageBuilderConfig {
            maximum_image_size: 1024,
            require_non_empty_segments: false,
        });

        let result = builder.build(&[]).unwrap();

        assert_eq!(result.image_size, 0);
        assert_eq!(result.loaded_segments, 0);
    }

    #[test]
    fn rejects_overlapping_segments() {
        let builder = ImageBuilder::default();

        let inputs = vec![
            input(".text", 0x400000, 0x100, 0x1000, vec![0; 0x100]),
            input(".data", 0x400800, 0x100, 0x1000, vec![0; 0x100]),
        ];

        assert!(matches!(
            builder.build(&inputs),
            Err(ImageBuilderError::OverlappingSegments(_))
        ));
    }

    #[test]
    fn rejects_insufficient_segment_data() {
        let builder = ImageBuilder::default();

        let inputs = vec![
            input(".text", 0x400000, 8, 8, vec![1, 2, 3]),
        ];

        assert_eq!(
            builder.build(&inputs).unwrap_err(),
            ImageBuilderError::InsufficientSegmentData
        );
    }

    #[test]
    fn rejects_image_above_size_limit() {
        let builder = ImageBuilder::new(ImageBuilderConfig {
            maximum_image_size: 0x1000,
            require_non_empty_segments: true,
        });

        let inputs = vec![
            input(".text", 0x400000, 4, 4, vec![1, 2, 3, 4]),
            input(".data", 0x500000, 4, 4, vec![5, 6, 7, 8]),
        ];

        assert_eq!(
            builder.build(&inputs).unwrap_err(),
            ImageBuilderError::ImageSizeExceeded
        );
    }

    #[test]
    fn preserves_gaps_between_segments() {
        let builder = ImageBuilder::default();

        let inputs = vec![
            input(".text", 0x1000, 2, 2, vec![1, 2]),
            input(".data", 0x2000, 2, 2, vec![3, 4]),
        ];

        let result = builder.build(&inputs).unwrap();

        assert_eq!(
            result.image.read(VirtualAddress(0x1800), 4).unwrap(),
            &[0, 0, 0, 0]
        );
    }

    #[test]
    fn supports_segments_in_unsorted_input_order() {
        let builder = ImageBuilder::default();

        let inputs = vec![
            input(".data", 0x3000, 2, 2, vec![3, 4]),
            input(".text", 0x1000, 2, 2, vec![1, 2]),
        ];

        let result = builder.build(&inputs).unwrap();

        assert_eq!(result.base_address, VirtualAddress(0x1000));
        assert_eq!(
            result.image.read(VirtualAddress(0x1000), 2).unwrap(),
            &[1, 2]
        );
    }
}
