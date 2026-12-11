//! Fiat-Shamir 转录本
//!
//! 使用 Merlin（STROBE-based）实现非交互式零知识证明的 Fiat-Shamir 变换。
//! 所有 Sigma 协议和适配器签名的 challenge 生成都通过此模块完成。

use crate::error::FdeError;
use ark_ff::PrimeField;
use ark_serialize::CanonicalSerialize;
use merlin::Transcript;

/// Fiat-Shamir 转录本封装
pub struct FsTranscript {
    inner: Transcript,
}

impl FsTranscript {
    /// 创建新转录本，绑定到协议标签
    ///
    /// `label` 应为协议唯一标识，如 `"fde-sigma-proof-v1"`
    pub fn new(label: &'static [u8]) -> Self {
        Self {
            inner: Transcript::new(label),
        }
    }

    /// 吸收任意可规范序列化的对象。
    ///
    /// Arkworks 的 compressed canonical encoding 固定了点的坐标、符号位和
    /// 标量端序，避免同一个数学对象有多种可哈希编码。
    pub fn absorb_serializable<T: CanonicalSerialize>(
        &mut self,
        label: &'static [u8],
        value: &T,
    ) -> Result<(), FdeError> {
        let mut buf = Vec::new();
        value
            .serialize_compressed(&mut buf)
            .map_err(|error| FdeError::SerializationError(error.to_string()))?;
        self.inner.append_message(label, &buf);
        Ok(())
    }

    /// 吸收标量域元素。
    pub fn absorb_scalar<F: PrimeField>(
        &mut self,
        label: &'static [u8],
        scalar: &F,
    ) -> Result<(), FdeError> {
        self.absorb_serializable(label, scalar)
    }

    /// 吸收任意字节
    pub fn absorb_bytes(&mut self, label: &'static [u8], bytes: &[u8]) {
        self.inner.append_message(label, bytes);
    }

    /// 生成 Fiat--Shamir challenge scalar。
    ///
    /// 从转录本当前状态挤压出一个标量域元素。
    /// 拒绝大于等于模数的采样，避免直接取模的偏差；零值合法。
    pub fn squeeze_scalar<F: PrimeField>(&mut self, label: &'static [u8]) -> F {
        let bits = F::MODULUS_BIT_SIZE as usize;
        let mut bytes = vec![0u8; bits.div_ceil(8)];
        loop {
            self.inner.challenge_bytes(label, &mut bytes);
            if !bits.is_multiple_of(8) {
                *bytes.last_mut().unwrap() &= (1u8 << (bits % 8)) - 1;
            }
            if let Some(value) = F::from_random_bytes(&bytes) {
                return value;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pairing::Scalar;

    /// Identical labeled input must produce an identical field challenge.
    #[test]
    fn test_transcript_determinism() {
        let mut t1 = FsTranscript::new(b"test");
        t1.absorb_bytes(b"data", b"hello");
        let c1 = t1.squeeze_scalar::<Scalar>(b"challenge");

        let mut t2 = FsTranscript::new(b"test");
        t2.absorb_bytes(b"data", b"hello");
        let c2 = t2.squeeze_scalar::<Scalar>(b"challenge");

        assert_eq!(c1, c2, "transcript must be deterministic");
    }

    /// Changing absorbed bytes must change the deterministic challenge.
    #[test]
    fn test_different_data_different_challenge() {
        let mut t1 = FsTranscript::new(b"test");
        t1.absorb_bytes(b"data", b"hello");
        let c1 = t1.squeeze_scalar::<Scalar>(b"challenge");

        let mut t2 = FsTranscript::new(b"test");
        t2.absorb_bytes(b"data", b"world");
        let c2 = t2.squeeze_scalar::<Scalar>(b"challenge");

        assert_ne!(c1, c2);
    }
}
