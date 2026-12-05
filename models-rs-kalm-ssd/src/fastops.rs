//! Speed ops for the KaLM port (CPU, f32 activations).
//! * `gelu_mul(g, u)` = gelu_tanh(g) * u, fused and rayon-parallel (candle's gelu is single-threaded: 108 ms at
//!   (3800, 2048) vs ~5 ms here).
//! * `Q8Lin`: ggml Q8_0 weights + Q8_0-quantized activations, rayon over output rows, candle's (AVX2 when built
//!   with target-cpu=native) `BlockQ8_0::vec_dot`. candle's own CPU QMatMul for Q8_0 runs single-threaded.
use anyhow::{bail, Result};
use candle_core::quantized::k_quants::{BlockQ8_0, GgmlType};
use candle_core::{CpuStorage, CustomOp2, Layout, Shape, Tensor};
use rayon::prelude::*;

const SQRT_2_OVER_PI: f32 = 0.797_884_6;

#[inline]
fn gelu_tanh(x: f32) -> f32 {
    0.5 * x * (1.0 + (SQRT_2_OVER_PI * (x + 0.044715 * x * x * x)).tanh())
}

struct GeluMul;
impl CustomOp2 for GeluMul {
    fn name(&self) -> &'static str {
        "kalm-gelu-mul"
    }
    fn cpu_fwd(
        &self,
        s1: &CpuStorage,
        l1: &Layout,
        s2: &CpuStorage,
        l2: &Layout,
    ) -> candle_core::Result<(CpuStorage, Shape)> {
        if l1.shape() != l2.shape() {
            candle_core::bail!("gelu_mul shape mismatch {:?} {:?}", l1.shape(), l2.shape());
        }
        let (Some((a0, a1)), Some((b0, b1))) = (l1.contiguous_offsets(), l2.contiguous_offsets())
        else {
            candle_core::bail!("gelu_mul needs contiguous inputs");
        };
        let g = &s1.as_slice::<f32>()?[a0..a1];
        let u = &s2.as_slice::<f32>()?[b0..b1];
        let mut out = vec![0f32; g.len()];
        out.par_chunks_mut(8192)
            .zip(g.par_chunks(8192).zip(u.par_chunks(8192)))
            .for_each(|(o, (g, u))| {
                for i in 0..o.len() {
                    o[i] = gelu_tanh(g[i]) * u[i];
                }
            });
        Ok((CpuStorage::F32(out), l1.shape().clone()))
    }
}

/// gelu_tanh(g) * u, both (T, I) f32.
pub fn gelu_mul(g: &Tensor, u: &Tensor) -> Result<Tensor> {
    Ok(g.contiguous()?
        .apply_op2_no_bwd(&u.contiguous()?, &GeluMul)?)
}

/// Q8_0 linear layer: y = x W^T with W (n, k) quantized per 32-block, x quantized per row per 32-block.
pub struct Q8Lin {
    w: Vec<BlockQ8_0>,
    n: usize,
    k: usize,
}

impl Q8Lin {
    pub fn new(w: &Tensor) -> Result<Self> {
        let (n, k) = w.dims2()?;
        if k % 32 != 0 {
            bail!("Q8Lin: in-features {k} not a multiple of 32");
        }
        let data = w
            .flatten_all()?
            .to_dtype(candle_core::DType::F32)?
            .to_vec1::<f32>()?;
        let nb = k / 32;
        let mut blocks = vec![BlockQ8_0::zeros(); n * nb];
        blocks
            .par_chunks_mut(nb)
            .zip(data.par_chunks(k))
            .for_each(|(b, r)| BlockQ8_0::from_float(r, b));
        Ok(Self { w: blocks, n, k })
    }

    /// x: (T, k) -> (T, n)
    pub fn fwd(&self, x: &Tensor) -> Result<Tensor> {
        let (t, k) = x.dims2()?;
        if k != self.k {
            bail!("Q8Lin: x has {k} features, weight expects {}", self.k);
        }
        let xs = x.contiguous()?.flatten_all()?.to_vec1::<f32>()?;
        let nb = k / 32;
        let mut xq = vec![BlockQ8_0::zeros(); t * nb];
        xq.par_chunks_mut(nb)
            .zip(xs.par_chunks(k))
            .for_each(|(b, r)| BlockQ8_0::from_float(r, b));
        let n = self.n;
        let mut dst = vec![0f32; t * n];
        // tile: 8 activation rows per task, 64 weight rows per inner tile (keeps the weight tile in L1/L2)
        const RT: usize = 8;
        const CT: usize = 64;
        dst.par_chunks_mut(RT * n)
            .enumerate()
            .for_each(|(ri, dchunk)| {
                let r0 = ri * RT;
                let rows = dchunk.len() / n;
                for c0 in (0..n).step_by(CT) {
                    let c1 = (c0 + CT).min(n);
                    for r in 0..rows {
                        let xr = &xq[(r0 + r) * nb..(r0 + r + 1) * nb];
                        let drow = &mut dchunk[r * n..(r + 1) * n];
                        for c in c0..c1 {
                            drow[c] = BlockQ8_0::vec_dot(k, &self.w[c * nb..(c + 1) * nb], xr);
                        }
                    }
                }
            });
        Ok(Tensor::from_vec(dst, (t, n), x.device())?)
    }
}
