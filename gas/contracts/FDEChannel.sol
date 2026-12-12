// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ClaimCryptoV2} from "./ClaimCrypto.sol";

/// @notice Experimental native-ETH escrow for the balance-pair claim Ω=(T,σ,r).
/// @dev Settlement awards withdrawable shares. A fresh channel ID cannot be reused.
contract FDEChannelV2 {
    enum Phase { Unused, Open, AwaitingSeller, Closed }
    struct Channel {
        address buyer;
        uint64 deposit;
        Phase phase;
        address seller;
        uint64 window;
        uint256 deadline;
        bytes pk;
    }
    struct Claim {
        uint64 buyerAmount;
        uint64 sellerAmount;
        bytes R;
        uint256 s;
        uint256 mask;
    }
    bytes public g;
    bytes public h;
    uint64 public immutable deltaBlocks;
    mapping(bytes32 => Channel) public channels;
    mapping(address => mapping(address => bool)) public activePair;
    mapping(address => uint256) public credit;

    event Opened(bytes32 indexed id, bytes32 indexed sid, address indexed buyer,
                 address seller, uint64 deposit, uint64 window, bytes pk);
    event Closing(bytes32 indexed id, uint256 deadline);
    event Published(bytes32 indexed id, uint64 buyerAmount, uint64 sellerAmount,
                    bytes R, uint256 s, uint256 mask);
    event Closed(bytes32 indexed id, bool accepted, uint64 buyerAmount, uint64 sellerAmount);
    event Withdrawn(address indexed owner, address indexed to, uint256 amount);

    error InvalidParameters();
    error NotPermitted();
    error WrongPhase();
    error OutsideWindow();
    error TransferFailed();

    /// @notice Install common BLS bases and the experiment's assumed inclusion-delay bound.
    constructor(bytes memory g_, bytes memory h_, uint64 deltaBlocks_) {
        if (!ClaimCryptoV2.validKey(g_) || !ClaimCryptoV2.validKey(h_) ||
            keccak256(g_) == keccak256(h_)) revert InvalidParameters();
        g = g_;
        h = h_;
        deltaBlocks = deltaBlocks_;
    }

    /// @notice Bind a fresh identifier to both roles, session, chain and contract.
    function channelId(bytes32 sid, bytes32 salt, address buyer, address seller)
        public view returns (bytes32)
    {
        return keccak256(abi.encode(block.chainid, address(this), sid, salt, buyer, seller));
    }

    /// @notice Debit the buyer's deposit and admit only one live channel per ordered pair.
    function open(bytes32 sid, bytes32 salt, address seller, bytes calldata pk, uint64 window)
        external payable returns (bytes32 id)
    {
        if (seller == address(0) || seller == msg.sender || window <= deltaBlocks ||
            msg.value == 0 || msg.value > type(uint64).max || !ClaimCryptoV2.validKey(pk))
            revert InvalidParameters();
        id = channelId(sid, salt, msg.sender, seller);
        Channel storage c = channels[id];
        if (c.phase != Phase.Unused || activePair[msg.sender][seller]) revert WrongPhase();
        c.buyer = msg.sender;
        c.deposit = uint64(msg.value);
        c.phase = Phase.Open;
        c.seller = seller;
        c.window = window;
        c.pk = pk;
        activePair[msg.sender][seller] = true;
        emit Opened(id, sid, msg.sender, seller, c.deposit, window, pk);
    }

    /// @notice Seller-initiated close: publish and split if valid, otherwise refund.
    function sellerClose(bytes32 id, Claim calldata claim) external {
        _resolve(id, _seller(id, Phase.Open), claim);
    }

    /// @notice Encode the seller's explicit empty claim without a dummy signature.
    function sellerRefund(bytes32 id) external {
        Channel storage c = _seller(id, Phase.Open);
        _settle(id, c, c.deposit, 0, false);
    }

    /// @notice Buyer close begins the response window at the on-chain notification block.
    function buyerClose(bytes32 id) external {
        Channel storage c = channels[id];
        if (c.phase != Phase.Open) revert WrongPhase();
        if (msg.sender != c.buyer) revert NotPermitted();
        c.phase = Phase.AwaitingSeller;
        c.deadline = block.number + uint256(c.window);
        emit Closing(id, c.deadline);
    }

    /// @notice Timely seller response: same ValidClaim predicate as direct close.
    function respond(bytes32 id, Claim calldata claim) external {
        _resolve(id, _responseChannel(id), claim);
    }

    /// @notice Timely empty response settles entirely to the buyer.
    function concede(bytes32 id) external {
        Channel storage c = _responseChannel(id);
        _settle(id, c, c.deposit, 0, false);
    }

    /// @notice Materialize the abstract timeout by a permissionless EVM transaction.
    function expire(bytes32 id) external {
        Channel storage c = channels[id];
        if (c.phase != Phase.AwaitingSeller) revert WrongPhase();
        if (block.number < c.deadline) revert OutsideWindow();
        _settle(id, c, c.deposit, 0, false);
    }

    /// @notice Transfer a previously awarded share. One recipient cannot block the other.
    function withdraw(address payable to) external {
        uint256 amount = credit[msg.sender];
        if (amount == 0 || to == address(0)) revert NotPermitted();
        credit[msg.sender] = 0;
        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert TransferFailed();
        emit Withdrawn(msg.sender, to, amount);
    }

    /// @dev Require the recorded seller and the exact expected channel phase.
    function _seller(bytes32 id, Phase expected) private view returns (Channel storage c) {
        c = channels[id];
        if (c.phase != expected) revert WrongPhase();
        if (msg.sender != c.seller) revert NotPermitted();
    }

    /// @dev Responses require t < τ, whereas expiration is allowed at t = τ.
    function _responseChannel(bytes32 id) private view returns (Channel storage c) {
        c = _seller(id, Phase.AwaitingSeller);
        if (block.number >= c.deadline) revert OutsideWindow();
    }

    /// @dev Enforce the nonnegative signed balance split without overflowing uint64.
    function _resolve(bytes32 id, Channel storage c, Claim calldata a) private {
        bool ok = a.buyerAmount <= c.deposit && a.sellerAmount == c.deposit - a.buyerAmount &&
            ClaimCryptoV2.verify(g, h, c.pk, id, a.buyerAmount, a.sellerAmount, a.mask, a.R, a.s);
        if (ok) {
            emit Published(id, a.buyerAmount, a.sellerAmount, a.R, a.s, a.mask);
            _settle(id, c, a.buyerAmount, a.sellerAmount, true);
        } else {
            _settle(id, c, c.deposit, 0, false);
        }
    }

    /// @dev Finalize once, release the ordered pair, then credit its two balances.
    function _settle(bytes32 id, Channel storage c, uint64 buyerAmount, uint64 sellerAmount,
                     bool accepted) private {
        c.phase = Phase.Closed;
        delete activePair[c.buyer][c.seller];
        if (buyerAmount != 0) credit[c.buyer] += buyerAmount;
        if (sellerAmount != 0) credit[c.seller] += sellerAmount;
        emit Closed(id, accepted, buyerAmount, sellerAmount);
    }
}
