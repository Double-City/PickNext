//! sigconf.tex Claim Syntax and Payment Channel Contract.
//! Authenticated caller identities and delivery times are supplied by the host.
//! This is an escrow state-machine model, not a blockchain/consensus engine.
use crate::{
    error::FdeError,
    pairing::*,
    parameters::PublicParameters,
    schnorr::{self, SchnorrSignature},
};
use ark_ec::CurveGroup;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Valid};
use sha3::{Digest, Sha3_256};

/// Namespace identifiers: logical channels are bound to (sid,cid).
pub type Identity = [u8; 32];
/// eta from Notation, with the instance's sid/cid made explicit.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct ChannelDescriptor {
    /// Data-session namespace (not part of the batch-proof statement).
    pub session_id: Identity,
    /// Fresh channel identifier; the host must enforce global uniqueness.
    pub channel_id: Identity,
    /// Authenticated funding account.
    pub buyer: Identity,
    /// Fixed authenticated recipient.
    pub seller: Identity,
    /// Initial buyer balance, required equal to amt.
    pub initial_balance: u64,
    /// Locked amount amt.
    pub deposit: u64,
    /// Schnorr verification key g^b.
    pub buyer_public_key: G1Point,
    /// Seller response duration after delivery of Closing.
    pub challenge_window: u64,
}
impl ChannelDescriptor {
    /// Check eta's shape; fresh cid and account authentication are host duties.
    pub fn validate(&self) -> Result<(), FdeError> {
        self.check()
            .map_err(|_| FdeError::InvalidPoint("descriptor"))?;
        if self.initial_balance != self.deposit
            || self.buyer == self.seller
            || self.challenge_window == 0
        {
            return Err(FdeError::InvalidParameter("invalid eta"));
        }
        Ok(())
    }
    /// Honest Exchange computes bal_B=amt-j*delta with overflow protection.
    pub fn state(&self, j: u64, price: u64) -> Result<ChannelState, FdeError> {
        if j == 0 || price == 0 {
            return Err(FdeError::InvalidParameter("j and price must be positive"));
        }
        let paid = j
            .checked_mul(price)
            .ok_or(FdeError::InvalidChannelState("price overflow"))?;
        let balance = self
            .deposit
            .checked_sub(paid)
            .ok_or(FdeError::InvalidChannelState("insufficient escrow"))?;
        Ok(ChannelState {
            session_id: self.session_id,
            channel_id: self.channel_id,
            buyer_balance: balance,
        })
    }
}
/// Concrete chstate encoding includes channel namespace to prevent replay.
/// Only buyer_balance is an economic field; j remains the local round counter.
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct ChannelState {
    /// Session namespace.
    pub session_id: Identity,
    /// Escrow namespace.
    pub channel_id: Identity,
    /// Signed remaining buyer balance.
    pub buyer_balance: u64,
}
/// m_(j,i)=(chstate_j,i,d_i).
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct RoundMessage {
    /// Signed channel state.
    pub state: ChannelState,
    /// Selected data coordinate.
    pub index: u64,
    /// d_i=H(encode(i,B_i)); no extra sid/cid inside this digest.
    pub digest: [u8; 32],
}
impl RoundMessage {
    /// Construct the honest-round message from eta,j,i and B_i.
    pub fn new(
        eta: &ChannelDescriptor,
        j: u64,
        price: u64,
        index: u64,
        b: G1Point,
    ) -> Result<Self, FdeError> {
        Ok(Self {
            state: eta.state(j, price)?,
            index,
            digest: release_digest(index, b)?,
        })
    }
    /// M=encode("FDE/claim",m), using fixed canonical field encodings.
    pub fn encode(&self) -> Result<Vec<u8>, FdeError> {
        let mut out = b"FDE/claim".to_vec();
        self.serialize_compressed(&mut out)
            .map_err(|e| FdeError::SerializationError(e.to_string()))?;
        Ok(out)
    }
}
/// Exact digest input is the canonical tuple (i,B). SHA3-256 is the concrete H.
pub fn release_digest(index: u64, b: G1Point) -> Result<[u8; 32], FdeError> {
    b.check().map_err(|_| FdeError::InvalidPoint("B"))?;
    let mut bytes = Vec::new();
    index
        .serialize_compressed(&mut bytes)
        .map_err(|e| FdeError::SerializationError(e.to_string()))?;
    b.serialize_compressed(&mut bytes)
        .map_err(|e| FdeError::SerializationError(e.to_string()))?;
    Ok(Sha3_256::digest(bytes).into())
}
/// Omega=(m,signature_B,B,r), with no seller signature or offer.
#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct Claim {
    /// Authorized state and release digest.
    pub message: RoundMessage,
    /// Completed buyer signature.
    pub signature: SchnorrSignature,
    /// Mask commitment B_i.
    pub b: G1Point,
    /// Released mask r_i.
    pub mask: Scalar,
}
/// ValidClaim checks exactly the paper's balance bound, release relation,
/// digest and buyer signature, plus canonical groups and instance namespace.
/// It does NOT add an unmentioned highest-j contest or i<n check; honest
/// Exchange enforces its own j, i, price and deposit rules before signing.
pub fn valid_claim(
    pp: &PublicParameters,
    eta: &ChannelDescriptor,
    c: &Claim,
) -> Result<(), FdeError> {
    eta.validate()?;
    c.check().map_err(|_| FdeError::InvalidPoint("claim"))?;
    if c.message.state.session_id != eta.session_id
        || c.message.state.channel_id != eta.channel_id
        || c.message.state.buyer_balance > eta.deposit
    {
        return Err(FdeError::ContextMismatch("claim channel/balance"));
    }
    if pp.mul_h(c.mask).into_affine() != c.b {
        return Err(FdeError::InvalidMaskOpening);
    }
    if c.message.digest != release_digest(c.message.index, c.b)? {
        return Err(FdeError::ContextMismatch("release digest"));
    }
    if !schnorr::verify(
        &pp.generator(),
        &eta.buyer_public_key,
        &c.message.encode()?,
        &c.signature,
    )? {
        return Err(FdeError::InvalidSignature);
    }
    Ok(())
}
/// Closed notification and logical settlement outputs; the host credits coins.
#[derive(Clone, Debug)]
pub struct Settlement {
    /// Instance that produced the authenticated result.
    pub descriptor: ChannelDescriptor,
    /// Refund/remaining balance sent to Buyer.
    pub buyer_balance: u64,
    /// amt-buyer_balance sent to Seller.
    pub seller_balance: u64,
    /// Valid claim published before Closed, for pending release recovery.
    pub claim: Option<Claim>,
}
/// Open -> AwaitingSeller -> Closed, or seller-initiated immediate Closed.
pub struct ChannelContract {
    eta: ChannelDescriptor,
    deadline: Option<u64>,
    settlement: Option<Settlement>,
    height: u64,
}
impl ChannelContract {
    /// Open: authenticated Buyer funds the escrow. Global freshness is external.
    pub fn open(
        eta: ChannelDescriptor,
        caller: Identity,
        buyer_funds: &mut u64,
    ) -> Result<Self, FdeError> {
        eta.validate()?;
        if caller != eta.buyer {
            return Err(FdeError::ContextMismatch("only buyer opens"));
        }
        let remaining = buyer_funds
            .checked_sub(eta.deposit)
            .ok_or(FdeError::InvalidChannelState("NoFund"))?;
        *buyer_funds = remaining;
        Ok(Self {
            eta,
            deadline: None,
            settlement: None,
            height: 0,
        })
    }
    /// Public descriptor supplied in Opened notifications.
    pub fn descriptor(&self) -> &ChannelDescriptor {
        &self.eta
    }
    /// Authenticated settlement notification, available at most once per close.
    pub fn settlement(&self) -> Option<&Settlement> {
        self.settlement.as_ref()
    }
    /// Seller response deadline, measured from Closing delivery.
    pub fn deadline(&self) -> Option<u64> {
        self.deadline
    }
    /// Reject operations after settlement or at a time earlier than the last call.
    fn check_time(&self, now: u64) -> Result<(), FdeError> {
        if self.settlement.is_some() || now < self.height {
            return Err(FdeError::InvalidChannelState("closed/backwards time"));
        }
        Ok(())
    }
    /// Finish escrow exactly once. None means full refund (Closed,bot).
    fn settle(&mut self, claim: Option<Claim>, now: u64) {
        let buyer_balance = claim
            .as_ref()
            .map_or(self.eta.deposit, |c| c.message.state.buyer_balance);
        self.settlement = Some(Settlement {
            descriptor: self.eta.clone(),
            buyer_balance,
            seller_balance: self.eta.deposit - buyer_balance,
            claim,
        });
        self.deadline = None;
        self.height = now;
    }
    /// Seller Close settles immediately. Buyer Close(bot) starts a timer; here
    /// now is Closing DELIVERY time (network/ledger delay is modeled externally).
    pub fn close(
        &mut self,
        pp: &PublicParameters,
        caller: Identity,
        claim: Option<Claim>,
        now: u64,
    ) -> Result<(), FdeError> {
        self.check_time(now)?;
        if self.deadline.is_some() {
            return Err(FdeError::InvalidChannelState("already closing"));
        }
        if caller == self.eta.seller {
            if let Some(c) = &claim {
                valid_claim(pp, &self.eta, c)?;
            }
            self.settle(claim, now);
        } else if caller == self.eta.buyer {
            if claim.is_some() {
                return Err(FdeError::InvalidChannelState("buyer must Close(bot)"));
            }
            self.deadline = Some(
                now.checked_add(self.eta.challenge_window)
                    .ok_or(FdeError::InvalidParameter("deadline overflow"))?,
            );
            self.height = now;
        } else {
            return Err(FdeError::ContextMismatch("unauthorized close"));
        }
        Ok(())
    }
    /// CloseRes is seller-only and valid strictly before tau. Invalid/empty
    /// response refunds Buyer; valid response publishes Omega' and settles.
    pub fn close_response(
        &mut self,
        pp: &PublicParameters,
        caller: Identity,
        claim: Option<Claim>,
        now: u64,
    ) -> Result<(), FdeError> {
        self.check_time(now)?;
        if caller != self.eta.seller {
            return Err(FdeError::ContextMismatch("only seller responds"));
        }
        let deadline = self
            .deadline
            .ok_or(FdeError::InvalidChannelState("not awaiting seller"))?;
        if now >= deadline {
            return Err(FdeError::InvalidChannelState("response deadline reached"));
        }
        let accepted = claim.filter(|c| valid_claim(pp, &self.eta, c).is_ok());
        self.settle(accepted, now);
        Ok(())
    }
    /// Expiry with no accepted response refunds the full escrow.
    pub fn expire(&mut self, now: u64) -> Result<(), FdeError> {
        self.check_time(now)?;
        if now
            < self
                .deadline
                .ok_or(FdeError::InvalidChannelState("no active timer"))?
        {
            return Err(FdeError::InvalidChannelState("deadline not reached"));
        }
        self.settle(None, now);
        Ok(())
    }
}
