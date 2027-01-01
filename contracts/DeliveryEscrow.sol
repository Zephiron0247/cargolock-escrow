pragma solidity ^0.8.20;

// OpenZeppelin contracts used for admin control and security
import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract DeliveryEscrow is Ownable, ReentrancyGuard {

    // penalty and voting constants
    uint256 public constant LATE_PENALTY_BPS  = 1000;   // 10% penalty
    uint256 public constant BPS_DENOMINATOR   = 10_000; // denominator for percentage math
    uint256 public constant MAJORITY_NUMERATOR   = 2;   // 2/3 majority voting
    uint256 public constant MAJORITY_DENOMINATOR = 3;

    // lifecycle of an order
    enum OrderStatus {
        Pending,        // order created but no driver yet
        Active,         // driver assigned and delivery ongoing
        Delivered,      // driver submitted delivery proof
        Confirmed,      // buyer confirmed delivery
        Completed,      // payments settled
        Disputed,       // buyer raised dispute
        DamageReported, // buyer reported damage
        Cancelled       // order cancelled
    }

    // possible delay reasons submitted by driver
    enum ExceptionType {
        TrafficDelay,
        InternetOutage,
        Accident,
        TyrePuncture,
        MedicalEmergency
    }

    // voting progress
    enum VoteStatus {
        NotStarted,
        Pending,
        Approved,
        Rejected
    }

    // who paid the delivery charge
    enum PaymentPayer {
        Seller,
        Buyer
    }

    // main order data stored on-chain
    struct Order {
        uint256         orderId;
        address payable seller;
        address payable buyer;
        address payable driver;
        uint256         productAmount;
        uint256         deliveryCharge;
        PaymentPayer    deliveryPayer;
        uint256         createdAt;
        uint256         deadline;
        string          deliveryProofHash;
        string          gpsCoordinates;
        OrderStatus     status;
        bool            isLate;
        bool            driverAcceptedPenalty;
    }

    // voting record used for disputes, damage, and exceptions
    struct VoteRecord {
        uint256     approveCount;
        uint256     rejectCount;
        VoteStatus  status;
        uint256     aiCertaintyScore;
        bool        aiScoreSubmitted;
        mapping(address => bool) hasVoted;
    }

    // exception submitted by driver
    struct Exception {
        uint256         orderId;
        ExceptionType   exceptionType;
        string          proofHash;
        string          gpsCoordinates;
        uint256         submittedAt;
        VoteRecord      vote;
        bool            resolved;
        bool            approved;
    }

    // incremental order counter
    uint256 private _nextOrderId;

    // core storage mappings
    mapping(uint256 => Order)     public orders;
    mapping(uint256 => VoteRecord) internal _disputeVotes;
    mapping(uint256 => VoteRecord) internal _damageVotes;
    mapping(uint256 => Exception) internal orderExceptions;

    // driver statistics tracking
    mapping(address => uint256) public driverReputation;
    mapping(address => uint256) public driverTotalDeliveries;
    mapping(address => uint256) public driverLateDeliveries;

    // verifier management
    mapping(address => bool)    public isVerifier;
    uint256                     public verifierCount;

    // AI oracle address
    address                     public aiOracle;

    // order lifecycle events
    event OrderCreated(uint256 indexed orderId, address indexed seller, uint256 productAmount, uint256 deliveryCharge, uint256 deadline);
    event BuyerDeliveryChargePaid(uint256 indexed orderId, address indexed buyer, uint256 amount);
    event DriverAssigned(uint256 indexed orderId, address indexed driver);
    event DeliveryProofSubmitted(uint256 indexed orderId, address indexed driver, string ipfsHash, string gps, bool isLate);
    event DeliveryConfirmed(uint256 indexed orderId, address indexed buyer);
    event PaymentsSettled(uint256 indexed orderId, uint256 sellerPayout, uint256 driverPayout, uint256 penaltyRefund, address penaltyRefundTo);
    event OrderCancelled(uint256 indexed orderId);

    // late penalty related events
    event DriverAcceptedLatePenalty(uint256 indexed orderId, address indexed driver);
    event LatePenaltyApplied(uint256 indexed orderId, uint256 penaltyAmount, address refundedTo);

    // exception events
    event ExceptionSubmitted(uint256 indexed orderId, ExceptionType exceptionType, string proofHash, string gps);
    event ExceptionResolved(uint256 indexed orderId, bool approved, uint256 newDeadline);

    // dispute events
    event DisputeRaised(uint256 indexed orderId, address indexed raisedBy);
    event DisputeResolved(uint256 indexed orderId, bool releasedToDriver);

    // damage reporting events
    event DamageReported(uint256 indexed orderId, address indexed buyer, string proofHash);
    event DamageResolved(uint256 indexed orderId, bool refundedToBuyer);

    // AI and voting events
    event AICertaintyScoreSubmitted(uint256 indexed orderId, string voteContext, uint256 score);
    event VoteCast(uint256 indexed orderId, string voteContext, address indexed verifier, bool approve);
    event VoteThresholdReached(uint256 indexed orderId, string voteContext, bool approved);

    // admin actions
    event VerifierAdded(address indexed verifier);
    event VerifierRemoved(address indexed verifier);
    event AIOracleSet(address indexed oracle);
    event ReputationUpdated(address indexed driver, uint256 newScore);

    // ensures only seller of that order can call
    modifier onlySeller(uint256 orderId) {
        require(msg.sender == orders[orderId].seller, "Escrow: not the seller");
        _;
    }

    // ensures only buyer
    modifier onlyBuyer(uint256 orderId) {
        require(msg.sender == orders[orderId].buyer, "Escrow: not the buyer");
        _;
    }

    // ensures only assigned driver
    modifier onlyDriver(uint256 orderId) {
        require(msg.sender == orders[orderId].driver, "Escrow: not the assigned driver");
        _;
    }

    // used when buyer OR seller can call
    modifier onlyBuyerOrSeller(uint256 orderId) {
        require(
            msg.sender == orders[orderId].buyer || msg.sender == orders[orderId].seller,
            "Escrow: not buyer or seller"
        );
        _;
    }

    // ensures correct order state
    modifier inStatus(uint256 orderId, OrderStatus expected) {
        require(orders[orderId].status == expected, "Escrow: invalid status for this action");
        _;
    }

    // verifier-only modifier
    modifier onlyVerifier() {
        require(isVerifier[msg.sender], "Escrow: not an approved verifier");
        _;
    }

    // AI oracle modifier
    modifier onlyAIOracle() {
        require(msg.sender == aiOracle, "Escrow: not the AI oracle");
        _;
    }

    // ensures minimum verifiers exist
    modifier requiresMinVerifiers() {
        require(verifierCount >= 3, "Escrow: minimum 3 verifiers required");
        _;
    }

    // contract deployer becomes owner
    constructor() Ownable(msg.sender) {}

    // admin adds a verifier
    function addVerifier(address verifier) external onlyOwner {
        require(verifier != address(0), "Escrow: zero address");
        require(!isVerifier[verifier], "Escrow: already a verifier");
        isVerifier[verifier] = true;
        verifierCount++;
        emit VerifierAdded(verifier);
    }

    // admin removes a verifier
    function removeVerifier(address verifier) external onlyOwner {
        require(isVerifier[verifier], "Escrow: not a verifier");
        isVerifier[verifier] = false;
        verifierCount--;
        emit VerifierRemoved(verifier);
    }

    // set AI oracle address
    function setAIOracle(address oracle) external onlyOwner {
        require(oracle != address(0), "Escrow: zero address");
        aiOracle = oracle;
        emit AIOracleSet(oracle);
    }

    // admin assigns driver once order is funded
    function assignDriver(uint256 orderId, address payable driver)
        external
        onlyOwner
    {
        Order storage order = orders[orderId];

        require(order.status == OrderStatus.Pending, "Escrow: order not pending");
        require(driver != address(0), "Escrow: zero address");
        require(driver != order.seller, "Escrow: driver cannot be seller");
        require(driver != order.buyer,  "Escrow: driver cannot be buyer");

        require(order.deliveryCharge > 0, "Escrow: delivery charge not yet paid");

        order.driver = driver;
        order.status = OrderStatus.Active;
        driverTotalDeliveries[driver]++;

        emit DriverAssigned(orderId, driver);
    }

    // admin can cancel pending order and refund seller
    function cancelOrder(uint256 orderId)
        external
        nonReentrant
        onlyOwner
        inStatus(orderId, OrderStatus.Pending)
    {
        Order storage order = orders[orderId];
        order.status = OrderStatus.Cancelled;

        uint256 totalRefund = order.productAmount + order.deliveryCharge;
        order.productAmount  = 0;
        order.deliveryCharge = 0;

        order.seller.transfer(totalRefund);

        emit OrderCancelled(orderId);
    }

    // seller creates an order and locks funds
    function createOrder(
        address payable buyerAddress,
        uint256 deliveryCharge,
        uint256 deadline,
        bool sellerPaysDelivery
    )
        external
        payable
        nonReentrant
        returns (uint256 orderId)
    {
        require(buyerAddress != address(0),          "Escrow: invalid buyer");
        require(buyerAddress != msg.sender,          "Escrow: seller cannot be buyer");
        require(deadline > block.timestamp,          "Escrow: deadline in past");
        require(deliveryCharge > 0,                  "Escrow: delivery charge must be > 0");

        uint256 productAmount;

        // calculate product payment depending on who pays delivery
        if (sellerPaysDelivery) {
            require(msg.value > deliveryCharge,      "Escrow: insufficient payment");
            productAmount = msg.value - deliveryCharge;
        } else {
            require(msg.value > 0,                   "Escrow: product payment required");
            productAmount = msg.value;
        }

        // generate next order id
        orderId = _nextOrderId++;

        // store order details
        orders[orderId] = Order({
            orderId:               orderId,
            seller:                payable(msg.sender),
            buyer:                 buyerAddress,
            driver:                payable(address(0)),
            productAmount:         productAmount,
            deliveryCharge:        sellerPaysDelivery ? deliveryCharge : 0,
            deliveryPayer:         sellerPaysDelivery ? PaymentPayer.Seller : PaymentPayer.Buyer,
            createdAt:             block.timestamp,
            deadline:              deadline,
            deliveryProofHash:     "",
            gpsCoordinates:        "",
            status:                OrderStatus.Pending,
            isLate:                false,
            driverAcceptedPenalty: false
        });

        emit OrderCreated(orderId, msg.sender, productAmount, deliveryCharge, deadline);
    }

    // buyer pays delivery charge if seller didn't
    function payDeliveryCharge(uint256 orderId)
        external
        payable
        nonReentrant
        onlyBuyer(orderId)
        inStatus(orderId, OrderStatus.Pending)
    {
        Order storage order = orders[orderId];

        require(order.deliveryPayer == PaymentPayer.Buyer, "Escrow: seller already paid delivery");
        require(order.deliveryCharge == 0,                 "Escrow: delivery charge already paid");
        require(msg.value > 0,                             "Escrow: must send delivery charge");

        order.deliveryCharge = msg.value;

        emit BuyerDeliveryChargePaid(orderId, msg.sender, msg.value);
    }

    // driver submits delivery proof (IPFS + GPS)
    function submitDeliveryProof(
        uint256 orderId,
        string calldata ipfsHash,
        string calldata gpsCoordinates
    )
        external
        onlyDriver(orderId)
        inStatus(orderId, OrderStatus.Active)
    {
        require(bytes(ipfsHash).length > 0,       "Escrow: IPFS hash empty");
        require(bytes(gpsCoordinates).length > 0, "Escrow: GPS empty");

        Order storage order = orders[orderId];

        bool late = block.timestamp > order.deadline;

        order.deliveryProofHash = ipfsHash;
        order.gpsCoordinates    = gpsCoordinates;
        order.isLate            = late;
        order.status            = OrderStatus.Delivered;

        emit DeliveryProofSubmitted(orderId, msg.sender, ipfsHash, gpsCoordinates, late);
    }

    // driver accepts late penalty
    function acceptLatePenalty(uint256 orderId)
        external
        nonReentrant
        onlyDriver(orderId)
        inStatus(orderId, OrderStatus.Delivered)
    {
        Order storage order = orders[orderId];

        require(order.isLate, "Escrow: delivery was not late");

        order.driverAcceptedPenalty = true;

        driverLateDeliveries[order.driver]++;

        emit DriverAcceptedLatePenalty(orderId, msg.sender);
    }

    // buyer confirms delivery and triggers payment settlement
    function confirmDelivery(uint256 orderId)
        external
        nonReentrant
        onlyBuyer(orderId)
        inStatus(orderId, OrderStatus.Delivered)
    {
        Order storage order = orders[orderId];

        order.status = OrderStatus.Confirmed;

        _settleAllPayments(orderId);

        emit DeliveryConfirmed(orderId, msg.sender);
    }

   /* // buyer raises dispute
    function raiseDispute(uint256 orderId)
        external
        onlyBuyer(orderId)
        inStatus(orderId, OrderStatus.Delivered)
    {
        orders[orderId].status = OrderStatus.Disputed;

        _disputeVotes[orderId].approveCount    = 0;
        _disputeVotes[orderId].rejectCount     = 0;
        _disputeVotes[orderId].status          = VoteStatus.Pending;
        _disputeVotes[orderId].aiScoreSubmitted = false;

        emit DisputeRaised(orderId, msg.sender);
    }*/

    /* // buyer reports damaged item
    function reportDamagedItem(
        uint256 orderId,
        string calldata proofHash
    )
        external
        onlyBuyer(orderId)
        inStatus(orderId, OrderStatus.Confirmed)
    {
        require(bytes(proofHash).length > 0, "Escrow: damage proof required");

        orders[orderId].status = OrderStatus.DamageReported;

        _damageVotes[orderId].approveCount     = 0;
        _damageVotes[orderId].rejectCount      = 0;
        _damageVotes[orderId].status           = VoteStatus.Pending;
        _damageVotes[orderId].aiScoreSubmitted  = false;

        emit DamageReported(orderId, msg.sender, proofHash);
    }*/

    // driver submits exception claim (traffic, accident etc)
    function submitException(
        uint256 orderId,
        ExceptionType exceptionType,
        string calldata proofHash,
        string calldata gpsCoordinates
    )
        external
        onlyDriver(orderId)
        inStatus(orderId, OrderStatus.Active)
        requiresMinVerifiers
    {
        require(bytes(proofHash).length > 0,       "Escrow: proof required");
        require(bytes(gpsCoordinates).length > 0,  "Escrow: GPS required");

        require(
            orderExceptions[orderId].submittedAt == 0,
            "Escrow: exception already submitted"
        );

        orderExceptions[orderId].orderId        = orderId;
        orderExceptions[orderId].exceptionType  = exceptionType;
        orderExceptions[orderId].proofHash      = proofHash;
        orderExceptions[orderId].gpsCoordinates = gpsCoordinates;
        orderExceptions[orderId].submittedAt    = block.timestamp;
        orderExceptions[orderId].resolved       = false;
        orderExceptions[orderId].approved       = false;

        orderExceptions[orderId].vote.approveCount     = 0;
        orderExceptions[orderId].vote.rejectCount      = 0;
        orderExceptions[orderId].vote.status           = VoteStatus.Pending;
        orderExceptions[orderId].vote.aiScoreSubmitted = false;

        emit ExceptionSubmitted(orderId, exceptionType, proofHash, gpsCoordinates);
    }

    // AI submits dispute score
    function submitAIDisputeScore(uint256 orderId, uint256 certaintyScore)
        external
        onlyAIOracle
        inStatus(orderId, OrderStatus.Disputed)
        requiresMinVerifiers
    {
        require(certaintyScore <= 100, "Escrow: score must be 0-100");

        require(!_disputeVotes[orderId].aiScoreSubmitted, "Escrow: score already submitted");

        _disputeVotes[orderId].aiCertaintyScore  = certaintyScore;
        _disputeVotes[orderId].aiScoreSubmitted  = true;

        emit AICertaintyScoreSubmitted(orderId, "dispute", certaintyScore);
    }

    // AI submits exception score
    function submitAIExceptionScore(uint256 orderId, uint256 certaintyScore)
        external
        onlyAIOracle
        requiresMinVerifiers
    {
        require(orderExceptions[orderId].submittedAt > 0, "Escrow: no exception");
        require(certaintyScore <= 100, "Escrow: score must be 0-100");

        require(!orderExceptions[orderId].vote.aiScoreSubmitted, "Escrow: score already submitted");

        orderExceptions[orderId].vote.aiCertaintyScore = certaintyScore;
        orderExceptions[orderId].vote.aiScoreSubmitted = true;

        emit AICertaintyScoreSubmitted(orderId, "exception", certaintyScore);
    }

 /*   // AI submits damage verification score
    function submitAIDamageScore(uint256 orderId, uint256 certaintyScore)
        external
        onlyAIOracle
        inStatus(orderId, OrderStatus.DamageReported)
        requiresMinVerifiers
    {
        require(certaintyScore <= 100, "Escrow: score must be 0-100");

        require(!_damageVotes[orderId].aiScoreSubmitted, "Escrow: score already submitted");

        _damageVotes[orderId].aiCertaintyScore = certaintyScore;
        _damageVotes[orderId].aiScoreSubmitted = true;

        emit AICertaintyScoreSubmitted(orderId, "damage", certaintyScore);
    }*/

    // verifiers vote on disputes
    function castDisputeVote(uint256 orderId, bool approveDriver)
        external
        nonReentrant
        onlyVerifier
        inStatus(orderId, OrderStatus.Disputed)
    {
        VoteRecord storage vr = _disputeVotes[orderId];

        require(vr.aiScoreSubmitted, "Escrow: waiting for AI score");
        require(vr.status == VoteStatus.Pending, "Escrow: dispute already resolved");
        require(!vr.hasVoted[msg.sender], "Escrow: already voted");

        vr.hasVoted[msg.sender] = true;

        if (approveDriver) {
            vr.approveCount++;
        } else {
            vr.rejectCount++;
        }

        emit VoteCast(orderId, "dispute", msg.sender, approveDriver);

        uint256 threshold = _majorityThreshold();

        if (vr.approveCount >= threshold) {
            vr.status = VoteStatus.Approved;

            emit VoteThresholdReached(orderId, "dispute", true);

            _executeDisputeRelease(orderId, true);

        } else if (vr.rejectCount >= threshold) {
            vr.status = VoteStatus.Rejected;

            emit VoteThresholdReached(orderId, "dispute", false);

            _executeDisputeRelease(orderId, false);
        }
    }

    // verifiers vote on exception claims
    function castExceptionVote(uint256 orderId, bool approve)
        external
        onlyVerifier
    {
        Exception storage ex = orderExceptions[orderId];

        require(ex.submittedAt > 0, "Escrow: no exception");

        require(ex.vote.aiScoreSubmitted, "Escrow: waiting for AI score");

        require(ex.vote.status == VoteStatus.Pending, "Escrow: exception already resolved");

        require(!ex.vote.hasVoted[msg.sender], "Escrow: already voted");

        ex.vote.hasVoted[msg.sender] = true;

        if (approve) {
            ex.vote.approveCount++;
        } else {
            ex.vote.rejectCount++;
        }

        emit VoteCast(orderId, "exception", msg.sender, approve);

        uint256 threshold = _majorityThreshold();

        if (ex.vote.approveCount >= threshold) {

            ex.vote.status  = VoteStatus.Approved;

            ex.resolved     = true;

            ex.approved     = true;

            // extend delivery deadline if exception accepted
            orders[orderId].deadline += 2 hours;

            orders[orderId].isLate    = false;

            emit VoteThresholdReached(orderId, "exception", true);

            emit ExceptionResolved(orderId, true, orders[orderId].deadline);

        } else if (ex.vote.rejectCount >= threshold) {

            ex.vote.status = VoteStatus.Rejected;

            ex.resolved    = true;

            ex.approved    = false;

            emit VoteThresholdReached(orderId, "exception", false);

            emit ExceptionResolved(orderId, false, orders[orderId].deadline);
        }
    }

/*  // verifiers vote on damage claims
    function castDamageVote(uint256 orderId, bool approve)
        external
        nonReentrant
        onlyVerifier
        inStatus(orderId, OrderStatus.DamageReported)
    {
        VoteRecord storage vr = _damageVotes[orderId];

        require(vr.aiScoreSubmitted, "Escrow: waiting for AI score");

        require(vr.status == VoteStatus.Pending, "Escrow: damage vote already resolved");

        require(!vr.hasVoted[msg.sender], "Escrow: already voted");

        vr.hasVoted[msg.sender] = true;

        if (approve) {
            vr.approveCount++;
        } else {
            vr.rejectCount++;
        }

        emit VoteCast(orderId, "damage", msg.sender, approve);

        uint256 threshold = _majorityThreshold();

        if (vr.approveCount >= threshold) {

            vr.status = VoteStatus.Approved;

            emit VoteThresholdReached(orderId, "damage", true);

            _executeDamageResolution(orderId, true);

        } else if (vr.rejectCount >= threshold) {

            vr.status = VoteStatus.Rejected;

            emit VoteThresholdReached(orderId, "damage", false);

            _executeDamageResolution(orderId, false);
        }
    }*/

    // view order details
    function getOrder(uint256 orderId)
        external view returns (Order memory)
    {
        return orders[orderId];
    }

    // driver stats view
    function getDriverReputation(address driver)
        external view returns (uint256 score, uint256 total, uint256 late)
    {
        return (driverReputation[driver], driverTotalDeliveries[driver], driverLateDeliveries[driver]);
    }

    // total orders created
    function totalOrders() external view returns (uint256) {
        return _nextOrderId;
    }

    // dispute voting info
    function getDisputeVoteInfo(uint256 orderId)
        external view returns (uint256 approveCount, uint256 rejectCount, uint256 aiScore, bool aiSubmitted, VoteStatus status)
    {
        VoteRecord storage vr = _disputeVotes[orderId];

        return (vr.approveCount, vr.rejectCount, vr.aiCertaintyScore, vr.aiScoreSubmitted, vr.status);
    }

    // damage voting info
    function getDamageVoteInfo(uint256 orderId)
        external view returns (uint256 approveCount, uint256 rejectCount, uint256 aiScore, bool aiSubmitted, VoteStatus status)
    {
        VoteRecord storage vr = _damageVotes[orderId];

        return (vr.approveCount, vr.rejectCount, vr.aiCertaintyScore, vr.aiScoreSubmitted, vr.status);
    }

    // basic exception info
    function getExceptionBasic(uint256 orderId)
        external view
        returns (
            uint256 _orderId,
            ExceptionType exceptionType,
            string memory proofHash,
            string memory gpsCoordinates,
            uint256 submittedAt,
            bool resolved,
            bool approved
        )
    {
        Exception storage ex = orderExceptions[orderId];

        return (ex.orderId, ex.exceptionType, ex.proofHash, ex.gpsCoordinates, ex.submittedAt, ex.resolved, ex.approved);
    }

    // exception voting info
    function getExceptionVote(uint256 orderId)
        external view
        returns (
            uint256 approveCount,
            uint256 rejectCount,
            VoteStatus voteStatus,
            uint256 aiCertaintyScore,
            bool aiScoreSubmitted
        )
    {
        Exception storage ex = orderExceptions[orderId];

        return (ex.vote.approveCount, ex.vote.rejectCount, ex.vote.status, ex.vote.aiCertaintyScore, ex.vote.aiScoreSubmitted);
    }

    // calculate 2/3 majority threshold
    function _majorityThreshold() internal view returns (uint256) {
        return (verifierCount * MAJORITY_NUMERATOR + MAJORITY_DENOMINATOR - 1)
               / MAJORITY_DENOMINATOR;
    }

    // handles payment settlement after delivery confirmation
    function _settleAllPayments(uint256 orderId) internal {

        Order storage order = orders[orderId];

        uint256 productAmount  = order.productAmount;

        uint256 deliveryAmount = order.deliveryCharge;

        uint256 driverPayout   = deliveryAmount;

        uint256 penaltyRefund  = 0;

        // check if late penalty applies
        bool penaltyApplies = order.isLate && (
            order.driverAcceptedPenalty ||
            (orderExceptions[orderId].resolved && !orderExceptions[orderId].approved)
        );

        if (penaltyApplies) {

            penaltyRefund = (deliveryAmount * LATE_PENALTY_BPS) / BPS_DENOMINATOR;

            driverPayout  = deliveryAmount - penaltyRefund;

            driverLateDeliveries[order.driver]++;
        }

        // clear balances before transfer
        order.productAmount  = 0;
        order.deliveryCharge = 0;

        order.status         = OrderStatus.Completed;

        // increase driver reputation
        driverReputation[order.driver] += 1;

        emit ReputationUpdated(order.driver, driverReputation[order.driver]);

        // determine refund recipient
        address payable penaltyRefundTo = order.deliveryPayer == PaymentPayer.Seller
            ? order.seller
            : order.buyer;

        if (productAmount > 0) {
            order.seller.transfer(productAmount);
        }

        if (driverPayout > 0) {
            order.driver.transfer(driverPayout);
        }

        if (penaltyRefund > 0) {
            penaltyRefundTo.transfer(penaltyRefund);

            emit LatePenaltyApplied(orderId, penaltyRefund, penaltyRefundTo);
        }

        emit PaymentsSettled(orderId, productAmount, driverPayout, penaltyRefund, penaltyRefundTo);
    }

    // executes dispute resolution
    function _executeDisputeRelease(uint256 orderId, bool releaseToDriver) internal {

        Order storage order = orders[orderId];

        if (releaseToDriver) {

            order.status = OrderStatus.Confirmed;

            _settleAllPayments(orderId);

        } else {

            uint256 totalRefund = order.productAmount + order.deliveryCharge;

            order.productAmount  = 0;

            order.deliveryCharge = 0;

            order.status         = OrderStatus.Cancelled;

            order.buyer.transfer(totalRefund);
        }

        emit DisputeResolved(orderId, releaseToDriver);
    }

  /*  // executes damage claim resolution
    function _executeDamageResolution(uint256 orderId, bool damageConfirmed) internal {

        Order storage order = orders[orderId];

        if (damageConfirmed) {

            uint256 refund = order.productAmount;

            order.productAmount = 0;

            order.status        = OrderStatus.Completed;

            order.buyer.transfer(refund);

        } else {

            uint256 sellerPay = order.productAmount;

            order.productAmount = 0;

            order.status        = OrderStatus.Completed;

            order.seller.transfer(sellerPay);
        }

        emit DamageResolved(orderId, damageConfirmed);
    }*/

    // prevents direct ETH transfers to contract
    receive() external payable {
        revert("Escrow: use createOrder() to fund");
    }
}