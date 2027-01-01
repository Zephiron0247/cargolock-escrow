// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

// Ready-made, widely used safety code from OpenZeppelin
import "@openzeppelin/contracts/access/Ownable.sol";          // "only the admin can do this"
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";   // stops repeat-withdraw attacks

/// Escrow: the contract holds the money and releases it only when the rules are met.
contract DeliveryEscrow is Ownable, ReentrancyGuard {

    // ---------- Fixed rules ----------
    uint256 public constant LATE_PENALTY_BPS = 1000;     // 1000 basis points = 10%
    uint256 public constant BPS_DENOMINATOR  = 10_000;   // 10000 basis points = 100%
    uint256 public constant CONFIRM_WINDOW   = 3 days;   // buyer's time to confirm or dispute
    uint256 public constant DELIVERY_GRACE   = 7 days;   // after this, an undelivered order can be refunded
    uint256 public constant DISPUTE_WINDOW   = 7 days;   // after this, admin can settle a stuck dispute

    // Stages of an order
    enum OrderStatus { Pending, Active, Delivered, Completed, Disputed, Cancelled }

    // Reasons a driver can give for a delay
    enum ExceptionType { TrafficDelay, InternetOutage, Accident, TyrePuncture, MedicalEmergency }

    struct Order {
        address payable seller;
        address payable buyer;
        address payable driver;
        uint256 price;               // product price, paid by the BUYER
        uint256 deliveryFee;         // agreed when the order is created
        uint256 deadline;            // latest on-time delivery
        uint256 deliveredAt;         // when the driver submitted proof
        string  deliveryProofHash;   // fingerprint of the proof file (IPFS)
        string  gpsCoordinates;
        OrderStatus status;
        bool sellerPaysDelivery;
        bool buyerPaid;
        bool isLate;
    }

    // One round of verifier voting
    struct Vote {
        uint256 approvals;
        uint256 rejections;
        bool    decided;
        uint256 aiScore;             // advice for verifiers only, does not decide anything
        bool    aiScoreSubmitted;
        mapping(address => bool) hasVoted;
    }

    // A driver's delay claim
    struct DelayClaim {
        ExceptionType reason;
        string proofHash;
        string gpsCoordinates;
        bool   submitted;
        bool   approved;
    }

    uint256 public totalOrders;
    mapping(uint256 => Order) private orders;       // read with getOrder()
    mapping(uint256 => DelayClaim) public delayClaims;
    mapping(uint256 => Vote) private delayVotes;
    mapping(uint256 => Vote) private disputeVotes;
    mapping(uint256 => uint256) public disputedAt;

    // Driver record
    mapping(address => uint256) public driverReputation;
    mapping(address => uint256) public driverTotalDeliveries;
    mapping(address => uint256) public driverLateDeliveries;

    // People allowed to vote, and the AI service address
    mapping(address => bool) public isVerifier;
    uint256 public verifierCount;
    address public aiOracle;

    // Events are logs that the app can listen to
    event OrderCreated(uint256 indexed orderId, address indexed seller, address indexed buyer);
    event OrderPaid(uint256 indexed orderId, uint256 amount);
    event DriverAssigned(uint256 indexed orderId, address indexed driver);
    event DeliveryProofSubmitted(uint256 indexed orderId, string proofHash, bool isLate);
    event PaymentsSettled(uint256 indexed orderId, uint256 sellerPayout, uint256 driverPayout, uint256 penalty);
    event OrderRefunded(uint256 indexed orderId);
    event DelayClaimed(uint256 indexed orderId, ExceptionType reason);
    event DisputeRaised(uint256 indexed orderId);
    event AIScoreSubmitted(uint256 indexed orderId, bool isDispute, uint256 score);
    event VoteCast(uint256 indexed orderId, address indexed verifier, bool isDispute, bool approve);
    event VoteDecided(uint256 indexed orderId, bool isDispute, bool approved);

    // The person who deploys the contract becomes admin
    constructor() Ownable(msg.sender) {}

    // Checks that the order is at the right stage
    modifier inStatus(uint256 orderId, OrderStatus expected) {
        require(orders[orderId].status == expected, "Wrong order status");
        _;
    }

    // Voting needs at least 3 verifiers
    modifier canVote() {
        require(isVerifier[msg.sender], "Not a verifier");
        require(verifierCount >= 3, "Need 3 verifiers");
        _;
    }

    // ---------- Admin setup ----------
    function addVerifier(address verifier) external onlyOwner {
        require(verifier != address(0) && !isVerifier[verifier], "Invalid verifier");
        isVerifier[verifier] = true;
        verifierCount++;
    }

    function removeVerifier(address verifier) external onlyOwner {
        require(isVerifier[verifier], "Not a verifier");
        isVerifier[verifier] = false;
        verifierCount--;
    }

    function setAIOracle(address oracle) external onlyOwner {
        require(oracle != address(0), "Zero address");
        aiOracle = oracle;
    }

    // ---------- Step 1: seller creates the order ----------
    // Seller sends money only if the seller is paying for delivery
    function createOrder(
        address payable buyer,
        uint256 price,
        uint256 deliveryFee,
        uint256 deadline,
        bool sellerPaysDelivery
    ) external payable returns (uint256 orderId) {
        require(buyer != address(0) && buyer != msg.sender, "Invalid buyer");
        require(price > 0 && deliveryFee > 0, "Amounts must be above 0");
        require(deadline > block.timestamp, "Deadline in past");
        require(msg.value == (sellerPaysDelivery ? deliveryFee : 0), "Wrong amount sent");

        orderId = totalOrders++;
        Order storage o = orders[orderId];
        o.seller = payable(msg.sender);
        o.buyer = buyer;
        o.price = price;
        o.deliveryFee = deliveryFee;
        o.deadline = deadline;
        o.sellerPaysDelivery = sellerPaysDelivery;

        emit OrderCreated(orderId, msg.sender, buyer);
    }

    // ---------- Step 2: buyer pays the exact amount ----------
    function payOrder(uint256 orderId) external payable inStatus(orderId, OrderStatus.Pending) {
        Order storage o = orders[orderId];
        require(msg.sender == o.buyer, "Not the buyer");
        require(!o.buyerPaid, "Already paid");
        require(block.timestamp < o.deadline, "Order expired");

        uint256 due = o.price + (o.sellerPaysDelivery ? 0 : o.deliveryFee);
        require(msg.value == due, "Wrong amount sent");   // no more 1-wei payments

        o.buyerPaid = true;
        emit OrderPaid(orderId, msg.value);
    }

    // ---------- Step 3: admin assigns a driver ----------
    function assignDriver(uint256 orderId, address payable driver)
        external onlyOwner inStatus(orderId, OrderStatus.Pending)
    {
        Order storage o = orders[orderId];
        require(o.buyerPaid, "Buyer has not paid");
        require(driver != address(0) && driver != o.seller && driver != o.buyer, "Invalid driver");

        o.driver = driver;
        o.status = OrderStatus.Active;
        driverTotalDeliveries[driver]++;
        emit DriverAssigned(orderId, driver);
    }

    // ---------- Step 4: driver submits proof ----------
    function submitDeliveryProof(uint256 orderId, string calldata proofHash, string calldata gps)
        external inStatus(orderId, OrderStatus.Active)
    {
        Order storage o = orders[orderId];
        require(msg.sender == o.driver, "Not the driver");
        require(bytes(proofHash).length > 0 && bytes(gps).length > 0, "Proof and GPS needed");

        o.deliveryProofHash = proofHash;
        o.gpsCoordinates = gps;
        o.deliveredAt = block.timestamp;
        o.isLate = block.timestamp > o.deadline;
        o.status = OrderStatus.Delivered;
        emit DeliveryProofSubmitted(orderId, proofHash, o.isLate);
    }

    // ---------- Step 5: money is released ----------
    // Normal path: buyer confirms
    function confirmDelivery(uint256 orderId)
        external nonReentrant inStatus(orderId, OrderStatus.Delivered)
    {
        Order storage o = orders[orderId];
        require(msg.sender == o.buyer, "Not the buyer");
        // Wait for the delay vote, but never longer than the confirm window
        bool votePending = delayClaims[orderId].submitted && !delayVotes[orderId].decided;
        require(!votePending || block.timestamp > o.deliveredAt + CONFIRM_WINDOW, "Delay vote pending");
        _settle(orderId);
    }

    // Buyer stayed silent: seller or driver can release the money
    function claimAfterTimeout(uint256 orderId)
        external nonReentrant inStatus(orderId, OrderStatus.Delivered)
    {
        Order storage o = orders[orderId];
        require(msg.sender == o.seller || msg.sender == o.driver, "Not seller or driver");
        require(block.timestamp > o.deliveredAt + CONFIRM_WINDOW, "Too early");
        _settle(orderId);
    }

    // ---------- Refunds ----------
    // Before a driver is assigned
    function cancelOrder(uint256 orderId)
        external nonReentrant inStatus(orderId, OrderStatus.Pending)
    {
        Order storage o = orders[orderId];
        require(msg.sender == o.seller || msg.sender == o.buyer || msg.sender == owner(), "Not allowed");
        _refund(orderId);
    }

    // Driver never delivered
    function refundUndelivered(uint256 orderId)
        external nonReentrant inStatus(orderId, OrderStatus.Active)
    {
        Order storage o = orders[orderId];
        require(msg.sender == o.seller || msg.sender == o.buyer, "Not seller or buyer");
        require(block.timestamp > o.deadline + DELIVERY_GRACE, "Too early");
        _refund(orderId);
    }

    // ---------- Delay claims ----------
    function submitDelayClaim(uint256 orderId, ExceptionType reason, string calldata proofHash, string calldata gps)
        external inStatus(orderId, OrderStatus.Active)
    {
        require(msg.sender == orders[orderId].driver, "Not the driver");
        require(!delayClaims[orderId].submitted, "Already claimed");
        require(bytes(proofHash).length > 0 && bytes(gps).length > 0, "Proof and GPS needed");

        delayClaims[orderId] = DelayClaim(reason, proofHash, gps, true, false);
        emit DelayClaimed(orderId, reason);
    }

    function voteOnDelay(uint256 orderId, bool approve) external canVote {
        Order storage o = orders[orderId];
        require(delayClaims[orderId].submitted, "No claim");
        require(o.status == OrderStatus.Active || o.status == OrderStatus.Delivered, "Voting closed");

        (bool decided, bool approved) = _castVote(delayVotes[orderId], approve);
        emit VoteCast(orderId, msg.sender, false, approve);
        if (!decided) return;

        if (approved) {
            delayClaims[orderId].approved = true;
            o.deadline += 2 hours;   // give the driver extra time
            // If already delivered, check again against the new deadline
            if (o.status == OrderStatus.Delivered) o.isLate = o.deliveredAt > o.deadline;
        }
        emit VoteDecided(orderId, false, approved);
    }

    // ---------- Disputes ----------
    function raiseDispute(uint256 orderId) external inStatus(orderId, OrderStatus.Delivered) {
        Order storage o = orders[orderId];
        require(msg.sender == o.buyer, "Not the buyer");
        require(block.timestamp <= o.deliveredAt + CONFIRM_WINDOW, "Too late to dispute");
        require(verifierCount >= 3, "Need 3 verifiers");

        o.status = OrderStatus.Disputed;
        disputedAt[orderId] = block.timestamp;
        emit DisputeRaised(orderId);
    }

    // approve = true means the driver did deliver
    function voteOnDispute(uint256 orderId, bool approve)
        external nonReentrant canVote inStatus(orderId, OrderStatus.Disputed)
    {
        (bool decided, bool approved) = _castVote(disputeVotes[orderId], approve);
        emit VoteCast(orderId, msg.sender, true, approve);
        if (!decided) return;

        emit VoteDecided(orderId, true, approved);
        if (approved) _settle(orderId);
        else _refund(orderId);
    }

    // Backup if verifiers never reach a decision
    function resolveStaleDispute(uint256 orderId, bool payDriver)
        external nonReentrant onlyOwner inStatus(orderId, OrderStatus.Disputed)
    {
        require(block.timestamp > disputedAt[orderId] + DISPUTE_WINDOW, "Too early");
        if (payDriver) _settle(orderId);
        else _refund(orderId);
    }

    // ---------- AI advice (does not change any result) ----------
    function submitAIScore(uint256 orderId, bool isDispute, uint256 score) external {
        require(msg.sender == aiOracle, "Not the AI oracle");
        require(score <= 100, "Score must be 0-100");
        if (isDispute) require(orders[orderId].status == OrderStatus.Disputed, "No dispute");
        else require(delayClaims[orderId].submitted, "No claim");

        Vote storage v = isDispute ? disputeVotes[orderId] : delayVotes[orderId];
        require(!v.aiScoreSubmitted, "Already submitted");
        v.aiScore = score;
        v.aiScoreSubmitted = true;
        emit AIScoreSubmitted(orderId, isDispute, score);
    }

    // ---------- Read-only helpers ----------
    function getOrder(uint256 orderId) external view returns (Order memory) {
        return orders[orderId];
    }

    function getVote(uint256 orderId, bool isDispute)
        external view returns (uint256 approvals, uint256 rejections, bool decided, uint256 aiScore)
    {
        Vote storage v = isDispute ? disputeVotes[orderId] : delayVotes[orderId];
        return (v.approvals, v.rejections, v.decided, v.aiScore);
    }

    // ---------- Internal helpers (only this contract can call them) ----------
    // Records one vote; a result needs 2/3 of verifiers (rounded up)
    function _castVote(Vote storage v, bool approve) private returns (bool decided, bool approved) {
        require(!v.decided, "Already decided");
        require(!v.hasVoted[msg.sender], "Already voted");
        v.hasVoted[msg.sender] = true;

        if (approve) v.approvals++;
        else v.rejections++;

        uint256 needed = (verifierCount * 2 + 2) / 3;
        approved = v.approvals >= needed;
        decided = approved || v.rejections >= needed;
        v.decided = decided;
    }

    // Pay seller and driver; a late driver loses 10% of the fee
    function _settle(uint256 orderId) private {
        Order storage o = orders[orderId];
        o.status = OrderStatus.Completed;   // update first, send money after

        uint256 penalty = o.isLate ? (o.deliveryFee * LATE_PENALTY_BPS) / BPS_DENOMINATOR : 0;
        if (o.isLate) driverLateDeliveries[o.driver]++;   // counted once, here only
        driverReputation[o.driver]++;

        _send(o.seller, o.price);
        _send(o.driver, o.deliveryFee - penalty);
        // Penalty goes back to whoever paid for delivery
        if (penalty > 0) _send(o.sellerPaysDelivery ? o.seller : o.buyer, penalty);

        emit PaymentsSettled(orderId, o.price, o.deliveryFee - penalty, penalty);
    }

    // Give everyone back exactly what they put in
    function _refund(uint256 orderId) private {
        Order storage o = orders[orderId];
        o.status = OrderStatus.Cancelled;

        uint256 toBuyer = 0;
        if (o.buyerPaid) toBuyer = o.price + (o.sellerPaysDelivery ? 0 : o.deliveryFee);

        if (toBuyer > 0) _send(o.buyer, toBuyer);
        if (o.sellerPaysDelivery) _send(o.seller, o.deliveryFee);

        emit OrderRefunded(orderId);
    }

    // Sends ETH and cancels the whole action if it fails
    function _send(address payable to, uint256 amount) private {
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "Payment failed");
    }
}