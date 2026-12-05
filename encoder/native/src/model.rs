// augmem native encoder v1 - nomic-embed-text-v1.5 backbone in candle 0.11.
// Arch per weights dump: fused Wqkv [2304,768], SwiGLU MLP
// (fc11/fc12 gated, fc2 down), pre-LayerNorm, no attention biases,
// token_type_embeddings [2,768], emb_ln over embeddings, rotary on q/k.
use candle_core::{DType, Device, Module, Tensor, D};
use candle_nn::{Linear, VarBuilder};

pub const N_LAYERS: usize = 12;
pub const D_MODEL: usize = 768;
pub const N_HEADS: usize = 12;
pub const HEAD_DIM: usize = D_MODEL / N_HEADS; // 64
pub const N_TOKEN_TYPES: usize = 2;
pub const VOCAB: usize = 30528;

#[derive(Clone)]
pub struct NomicBert {
    pub word_emb: candle_nn::Embedding,
    pub tok_type_emb: candle_nn::Embedding,
    pub emb_ln_w: Tensor,
    pub emb_ln_b: Tensor,
    pub layers: Vec<Block>,
}

#[derive(Clone)]
pub struct Block {
    pub norm1_w: Tensor,
    pub norm1_b: Tensor,
    pub wqkv: Linear,
    pub out_proj: Linear,
    pub norm2_w: Tensor,
    pub norm2_b: Tensor,
    pub fc11: Linear,
    pub fc12: Linear,
    pub fc2: Linear,
    /// activation-space LoRA (a: [r,768], b: [2304,r]) — None for inference.
    /// When Some, qkv_out = base(x) + (x @ (b@a)^T) * scale.
    pub lora: Option<(Tensor, Tensor)>,
    pub lora_scale: f64,
}

impl Block {
    fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let wqkv = Linear::new(vb.get((2304, D_MODEL), "attn.Wqkv.weight")?, None);
        let out_proj = Linear::new(vb.get((D_MODEL, D_MODEL), "attn.out_proj.weight")?, None);
        let fc11 = Linear::new(vb.get((3072, D_MODEL), "mlp.fc11.weight")?, None);
        let fc12 = Linear::new(vb.get((3072, D_MODEL), "mlp.fc12.weight")?, None);
        let fc2 = Linear::new(vb.get((D_MODEL, 3072), "mlp.fc2.weight")?, None);
        let norm1_w = vb.get((D_MODEL,), "norm1.weight")?;
        let norm1_b = vb.get((D_MODEL,), "norm1.bias")?;
        let norm2_w = vb.get((D_MODEL,), "norm2.weight")?;
        let norm2_b = vb.get((D_MODEL,), "norm2.bias")?;
        Ok(Block {
            norm1_w,
            norm1_b,
            wqkv,
            out_proj,
            norm2_w,
            norm2_b,
            fc11,
            fc12,
            fc2,
            lora: None,
            lora_scale: 0.0,
        })
    }
}

/// Differentiable layer-norm (candle's fast LayerNorm uses apply_op3_no_bwd = tape killer).
/// Same math: (x - mean) / sqrt(var + eps) * w + b — all autograd-tracked ops.
fn ln_tracked(x: &Tensor, w: &Tensor, b: &Tensor, eps: f64) -> candle_core::Result<Tensor> {
    let hidden = x.dim(candle_core::D::Minus1)? as f64;
    let mean = x
        .sum_keepdim(candle_core::D::Minus1)?
        .affine(1.0 / hidden, 0.0)?;
    let xc = x.broadcast_sub(&mean)?;
    let var = xc
        .sqr()?
        .sum_keepdim(candle_core::D::Minus1)?
        .affine(1.0 / hidden, 0.0)?;
    let inv_std = (var + eps)?.sqrt()?.recip()?;
    let xn = xc.broadcast_mul(&inv_std)?;
    xn.broadcast_mul(w)?.broadcast_add(b)
}

fn build_rope(
    head_dim: usize,
    ctx: usize,
    base: f32,
    device: &Device,
) -> candle_core::Result<(Tensor, Tensor)> {
    let half = head_dim / 2;
    let inv_freq: Vec<f32> = (0..half)
        .map(|i| 1.0 / base.powf(i as f32 * 2.0 / head_dim as f32))
        .collect();
    let inv = Tensor::from_vec(inv_freq, (1, half), device)?;
    let pos = Tensor::arange(0f32, ctx as f32, device)?.reshape((ctx, 1))?;
    let freqs = pos.matmul(&inv)?; // [ctx, half]
    let cos = freqs.cos()?.unsqueeze(2)?; // [ctx, half, 1]
    let sin = freqs.sin()?.unsqueeze(2)?;
    Ok((cos, sin))
}

fn rotate_half(x: &Tensor) -> candle_core::Result<Tensor> {
    let d = x.dim(D::Minus1)?;
    let half = d / 2;
    let x1 = x.narrow(D::Minus1, 0, half)?;
    let x2 = x.narrow(D::Minus1, half, d - half)?;
    Tensor::cat(&[&x2.neg()?, &x1], D::Minus1)
}

fn apply_rope(
    q: &Tensor,
    k: &Tensor,
    cos: &Tensor,
    sin: &Tensor,
) -> candle_core::Result<(Tensor, Tensor)> {
    let _s = q.dim(2)?;
    let _d = q.dim(D::Minus1)?;
    let cos_f = Tensor::cat(&[cos, cos], 1)?.squeeze(2)?; // [s, d]
    let sin_f = Tensor::cat(&[sin, sin], 1)?.squeeze(2)?; // [s, d]
    let cos_p = cos_f.unsqueeze(0)?.unsqueeze(0)?.broadcast_as(q.dims())?;
    let sin_p = sin_f.unsqueeze(0)?.unsqueeze(0)?.broadcast_as(k.dims())?;
    let q_rot = ((q * &cos_p)? + (&rotate_half(q)? * &sin_p)?)?;
    let k_rot = ((k * &cos_p)? + (&rotate_half(k)? * &sin_p)?)?;
    Ok((q_rot, k_rot))
}

impl NomicBert {
    pub fn load(vb: VarBuilder) -> candle_core::Result<Self> {
        let word_emb = candle_nn::Embedding::new(
            vb.get((VOCAB, D_MODEL), "embeddings.word_embeddings.weight")?,
            D_MODEL,
        );
        let tok_type_emb = candle_nn::Embedding::new(
            vb.get(
                (N_TOKEN_TYPES, D_MODEL),
                "embeddings.token_type_embeddings.weight",
            )?,
            D_MODEL,
        );
        let emb_ln_w = vb.get((D_MODEL,), "emb_ln.weight")?;
        let emb_ln_b = vb.get((D_MODEL,), "emb_ln.bias")?;
        let mut layers = Vec::with_capacity(N_LAYERS);
        for i in 0..N_LAYERS {
            layers.push(Block::load(vb.pp(format!("encoder.layers.{i}")))?);
        }
        Ok(NomicBert {
            word_emb,
            tok_type_emb,
            emb_ln_w,
            emb_ln_b,
            layers,
        })
    }

    pub fn forward(
        &self,
        input_ids: &Tensor,      // [b, s] u32
        token_type_ids: &Tensor, // [b, s] u32
        attention_mask: &Tensor, // [b, s] u32 (1 = keep)
        _rotary_layers: usize,   // unused after the fix: v1.5 applies rope to all layers
        device: &Device,
    ) -> candle_core::Result<Tensor> {
        let (bsz, seq) = (input_ids.dim(0)?, input_ids.dim(1)?);
        let we = self.word_emb.forward(input_ids);
        let te = self.tok_type_emb.forward(token_type_ids);
        let mut x = (we? + te?)?;
        x = ln_tracked(&x, &self.emb_ln_w, &self.emb_ln_b, 1e-12)?;

        let maskf = attention_mask
            .to_dtype(DType::F32)?
            .unsqueeze(1)?
            .unsqueeze(1)?; // [b,1,1,s]
        let maskf = maskf.broadcast_as((bsz, N_HEADS, seq, seq))?;
        let add = ((&maskf - 1.0)? * 1.0e9)?; // 1 -> 0, 0 -> -1e9
        let (cos, sin) = build_rope(HEAD_DIM, seq, 1000.0, device)?;

        for (_li, blk) in self.layers.iter().enumerate() {
            // postnorm: attn -> +residual -> norm1; mlp -> +residual -> norm2
            let qkv_base = blk.wqkv.forward(&x)?;
            let qkv = match &blk.lora {
                Some((a, b)) => {
                    let (b0, s0, d0) = (x.dim(0)?, x.dim(1)?, x.dim(2)?);
                    let x2 = x.reshape((b0 * s0, d0))?;
                    let hidden = x2.matmul(&a.t()?)?; // [n, r]
                    let da = hidden.matmul(&b.t()?)?.affine(blk.lora_scale, 0.0)?; // [n, 2304]
                    let da = da.reshape((b0, s0, 2304))?;
                    (qkv_base + da)?
                }
                None => qkv_base,
            };
            let qkv = qkv
                .reshape((bsz, seq, 3, N_HEADS, HEAD_DIM))?
                .permute((2, 0, 3, 1, 4))?; // [3, b, h, s, hd]
            let q = qkv.get(0)?;
            let k = qkv.get(1)?;
            let v = qkv.get(2)?;
            let (q, k) = apply_rope(&q, &k, &cos, &sin)?; // all layers
            let att = q.matmul(&k.t()?)?;
            let att = att.affine(1.0 / (HEAD_DIM as f64).sqrt(), 0.0)?;
            let att = att.broadcast_add(&add)?;
            let att = candle_nn::ops::softmax(&att, candle_core::D::Minus1)?; // differentiable (softmax_last_dim has no backward — tape killer)
            let ctx = att.matmul(&v)?; // [b, h, s, hd]
            let ctx = ctx.transpose(1, 2)?.reshape((bsz, seq, D_MODEL))?;
            let attn_out = blk.out_proj.forward(&ctx)?;
            x = ln_tracked(&(attn_out + x)?, &blk.norm1_w, &blk.norm1_b, 1e-12)?;

            // GatedMLP: y = fc11(x); gate = fc12(x); out = fc2(y * silu(gate))
            let y = blk.fc11.forward(&x)?;
            let gate = blk.fc12.forward(&x)?;
            let mlp = blk.fc2.forward(&(y * gate.silu()?)?)?;
            x = ln_tracked(&(mlp + x)?, &blk.norm2_w, &blk.norm2_b, 1e-12)?;
        }
        Ok(x) // [b, s, 768] token states; caller mean-pools
    }
}
