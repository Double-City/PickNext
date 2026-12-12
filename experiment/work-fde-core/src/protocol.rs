//! Prepare/Open/Exchange/Close from sigconf.tex. In-memory protocol state only.
//! No disk checkpoints, offers, arbitrary evaluation domains or highest-claim
//! contest extension. Host delivers authenticated channel events and deadlines.
use crate::{
    adaptor_sig::{self, AdaptorPreSignature},
    batch_proof::{self, BatchPuzzleProof, BatchStatement, PreparedProver},
    channel::{ChannelDescriptor, Claim, RoundMessage, Settlement},
    error::FdeError,
    pairing::*,
    parameters::PublicParameters,
    schnorr::{SchnorrKeypair, SchnorrSignature},
};
use ark_ec::CurveGroup;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{CryptoRng, RngCore};

/// Single Preauth(j,i,pre_signature) message; j and i are not interchangeable.
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct PreAuthorization {
    /// Expected next cumulative purchase number.
    pub sequence: u64,
    /// Chosen coordinate, including a previously bought coordinate if requested.
    pub index: u64,
    /// Buyer pre-signature for the derived M_(j,i).
    pub signature: AdaptorPreSignature,
}
/// Release(i,signature,r_i); j is obtained from Buyer's outstanding invocation.
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct Release {
    /// Data coordinate.
    pub index: u64,
    /// Completed Buyer authorization.
    pub signature: SchnorrSignature,
    /// Opening of B_i.
    pub mask: Scalar,
}
/// Local lifecycle; received events, not wall-clock sleeps, drive transitions.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Prepared,
    Open,
    Closing,
    Closed,
}

/// Seller retains registered witnesses and only its latest enforceable claim.
pub struct SellerSession<'a> {
    prepared: PreparedProver<'a>,
    eta: Option<ChannelDescriptor>,
    price: u64,
    completed: u64,
    latest: Option<Claim>,
    phase: Phase,
}
impl<'a> SellerSession<'a> {
    /// Enter Prepared after PuzzleGen/registration; proof generation is explicit
    /// via PreparedProver::prove so its cost is not confused with registration.
    pub fn new(prepared: PreparedProver<'a>) -> Self {
        Self {
            prepared,
            eta: None,
            price: 0,
            completed: 0,
            latest: None,
            phase: Phase::Prepared,
        }
    }
    /// Borrow x and witnesses locally; only x is sent to the buyer.
    pub fn prepared(&self) -> &PreparedProver<'a> {
        &self.prepared
    }
    /// Process the authenticated Opened notification and fixed price delta.
    pub fn opened(&mut self, eta: ChannelDescriptor, price: u64) -> Result<(), FdeError> {
        eta.validate()?;
        if self.phase != Phase::Prepared || price == 0 {
            return Err(FdeError::InvalidChannelState("Open phase/price"));
        }
        self.eta = Some(eta);
        self.price = price;
        self.phase = Phase::Open;
        Ok(())
    }
    /// Exchange seller step: exact j/budget/index/PreVerify checks, then Adapt.
    /// Persisting latest state is a deployment responsibility, not a timed I/O
    /// extension of this paper's cryptographic algorithm.
    pub fn accept_preauthorization(
        &mut self,
        pp: &PublicParameters,
        pre: &PreAuthorization,
    ) -> Result<Release, FdeError> {
        if pp.digest() != self.prepared.crs_digest() {
            return Err(FdeError::ContextMismatch("Exchange CRS"));
        }
        if self.phase != Phase::Open {
            return Err(FdeError::InvalidChannelState("seller is not open"));
        }
        let next = self
            .completed
            .checked_add(1)
            .ok_or(FdeError::InvalidChannelState("round overflow"))?;
        if pre.sequence != next {
            return Err(FdeError::InvalidChannelState("wrong purchase counter"));
        }
        let (value, mask) = self.prepared.release_witness(
            pre.index
                .try_into()
                .map_err(|_| FdeError::IndexOutOfRange(pre.index))?,
        )?;
        let x = self.prepared.statement();
        let eta = self.eta.as_ref().unwrap();
        let message = RoundMessage::new(eta, next, self.price, pre.index, x.b[pre.index as usize])?;
        let bytes = message.encode()?;
        if !adaptor_sig::pre_verify(
            &pp.generator(),
            &eta.buyer_public_key,
            &bytes,
            &x.a[pre.index as usize],
            &pre.signature,
        )? {
            return Err(FdeError::InvalidPreSignature);
        }
        let signature = adaptor_sig::adapt(
            &pp.generator(),
            &x.a[pre.index as usize],
            &pre.signature,
            value + mask,
        )?;
        self.latest = Some(Claim {
            message,
            signature: signature.clone(),
            b: x.b[pre.index as usize],
            mask,
        });
        self.completed = next;
        Ok(Release {
            index: pre.index,
            signature,
            mask,
        })
    }
    /// Suspend new rounds and return the latest claim for Close or CloseRes.
    pub fn begin_close(&mut self) -> Result<Option<Claim>, FdeError> {
        if self.phase != Phase::Open && self.phase != Phase::Closing {
            return Err(FdeError::InvalidChannelState("cannot close seller"));
        }
        self.phase = Phase::Closing;
        Ok(self.latest.clone())
    }
    /// Authenticated Closed event terminates the session; never reopens it.
    pub fn observe_closed(&mut self, result: &Settlement) -> Result<(), FdeError> {
        if self.eta.as_ref() != Some(&result.descriptor) {
            return Err(FdeError::ContextMismatch("closed descriptor"));
        }
        self.phase = Phase::Closed;
        Ok(())
    }
}

/// Single outstanding request; retained on timeout for claim-based extraction.
struct Pending {
    pre: PreAuthorization,
    message: RoundMessage,
}
/// Buyer verifies Prepare once, then issues one outstanding pre-signature.
pub struct BuyerSession {
    crs_digest: [u8; 32],
    statement: BatchStatement,
    key: SchnorrKeypair,
    eta: Option<ChannelDescriptor>,
    price: u64,
    completed: u64,
    pending: Option<Pending>,
    latest: Option<Claim>,
    phase: Phase,
}
impl BuyerSession {
    /// Prepare: full BatchVerify runs here; caller authenticates the intended
    /// C_phi/application metadata. No proof verification is repeated per item.
    pub fn new(
        pp: &PublicParameters,
        statement: BatchStatement,
        proof: &BatchPuzzleProof,
        key: SchnorrKeypair,
    ) -> Result<Self, FdeError> {
        batch_proof::verify(pp, &statement, proof)?;
        if pp.mul_g(key.secret).into_affine() != key.public {
            return Err(FdeError::InvalidParameter("inconsistent buyer key"));
        }
        Ok(Self {
            crs_digest: *pp.digest(),
            statement,
            key,
            eta: None,
            price: 0,
            completed: 0,
            pending: None,
            latest: None,
            phase: Phase::Prepared,
        })
    }
    /// Process Opened; ensure eta authenticates the key used by this Buyer.
    pub fn opened(&mut self, eta: ChannelDescriptor, price: u64) -> Result<(), FdeError> {
        eta.validate()?;
        if self.phase != Phase::Prepared || price == 0 {
            return Err(FdeError::InvalidChannelState("Open phase/price"));
        }
        if eta.buyer_public_key != self.key.public {
            return Err(FdeError::ContextMismatch("buyer key"));
        }
        self.eta = Some(eta);
        self.price = price;
        self.phase = Phase::Open;
        Ok(())
    }
    /// Exchange: choose ANY i<n, set j=l+1, form M, then PreSign.
    /// Detailed Construction allows repeated i; it is NOT a purchased-index set.
    pub fn presign(
        &mut self,
        pp: &PublicParameters,
        index: u64,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<PreAuthorization, FdeError> {
        if pp.digest() != &self.crs_digest {
            return Err(FdeError::ContextMismatch("Exchange CRS"));
        }
        if self.phase != Phase::Open || self.pending.is_some() {
            return Err(FdeError::InvalidChannelState("not open or request pending"));
        }
        if index >= self.statement.n {
            return Err(FdeError::IndexOutOfRange(index));
        }
        let next = self
            .completed
            .checked_add(1)
            .ok_or(FdeError::InvalidChannelState("round overflow"))?;
        let message = RoundMessage::new(
            self.eta.as_ref().unwrap(),
            next,
            self.price,
            index,
            self.statement.b[index as usize],
        )?;
        let signature = adaptor_sig::pre_sign(
            &pp.generator(),
            &self.key,
            &message.encode()?,
            &self.statement.a[index as usize],
            rng,
        )?;
        let pre = PreAuthorization {
            sequence: next,
            index,
            signature,
        };
        self.pending = Some(Pending {
            pre: pre.clone(),
            message,
        });
        Ok(pre)
    }
    /// Check Release and Extract (including both signature equations), then
    /// recover phi(i)=u-r. Errors leave the invocation unchanged for recovery.
    pub fn accept_release(
        &mut self,
        pp: &PublicParameters,
        release: &Release,
    ) -> Result<Scalar, FdeError> {
        if pp.digest() != &self.crs_digest {
            return Err(FdeError::ContextMismatch("Exchange CRS"));
        }
        if self.phase != Phase::Open && self.phase != Phase::Closing {
            return Err(FdeError::InvalidChannelState("buyer not active"));
        }
        let pending = self
            .pending
            .as_ref()
            .ok_or(FdeError::InvalidChannelState("no pending request"))?;
        if pending.pre.index != release.index {
            return Err(FdeError::ContextMismatch("release index"));
        }
        let i = release.index as usize;
        if pp.mul_h(release.mask).into_affine() != self.statement.b[i] {
            return Err(FdeError::InvalidMaskOpening);
        }
        let u = adaptor_sig::extract(
            &pp.generator(),
            &self.key.public,
            &pending.message.encode()?,
            &self.statement.a[i],
            &pending.pre.signature,
            &release.signature,
        )?;
        self.latest = Some(Claim {
            message: pending.message.clone(),
            signature: release.signature.clone(),
            b: self.statement.b[i],
            mask: release.mask,
        });
        self.completed = pending.pre.sequence;
        self.pending = None;
        Ok(u - release.mask)
    }
    /// Release timeout emits a local indication but does NOT discard Preauth:
    /// Seller might already possess an enforceable claim. Host may start Close.
    pub fn release_timed_out(&self) -> bool {
        self.pending.is_some()
    }
    /// Suspend new Exchange calls. Buyer must submit Close(bot), not a claim.
    pub fn begin_close(&mut self) -> Result<(), FdeError> {
        if self.phase != Phase::Open {
            return Err(FdeError::InvalidChannelState("buyer not open"));
        }
        self.phase = Phase::Closing;
        Ok(())
    }
    /// Apply the ordinary release checks to an authenticated published claim
    /// only when it matches the current invocation. Unrelated claims are ignored.
    pub fn observe_claim(
        &mut self,
        pp: &PublicParameters,
        claim: &Claim,
    ) -> Result<Option<Scalar>, FdeError> {
        let Some(pending) = &self.pending else {
            return Ok(None);
        };
        if claim.message != pending.message {
            return Ok(None);
        }
        if claim.b != self.statement.b[pending.pre.index as usize] {
            return Err(FdeError::ContextMismatch("published B"));
        }
        self.accept_release(
            pp,
            &Release {
                index: claim.message.index,
                signature: claim.signature.clone(),
                mask: claim.mask,
            },
        )
        .map(Some)
    }
    /// Closed follows Claim. This convenience also processes a bundled claim
    /// before terminating, so withheld releases can be recovered on settlement.
    pub fn observe_closed(
        &mut self,
        pp: &PublicParameters,
        result: &Settlement,
    ) -> Result<Option<Scalar>, FdeError> {
        if self.eta.as_ref() != Some(&result.descriptor) {
            return Err(FdeError::ContextMismatch("closed descriptor"));
        }
        let recovered = if let Some(claim) = &result.claim {
            self.observe_claim(pp, claim)?
        } else {
            None
        };
        self.phase = Phase::Closed;
        Ok(recovered)
    }
}
