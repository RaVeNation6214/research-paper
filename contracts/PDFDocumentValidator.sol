// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

/**
 * @title PDFDocumentValidator
 * @notice Blockchain-based PDF shadow-attack detection for e-governance.
 *         Implements Algorithms 1-5 from the paper:
 *         "Securing e-governance against shadow attacks with blockchain technology"
 *         Priyanka Mishra & Ganesan R, Scientific Reports (2025) 15:42306
 *
 * Block hash formula (Eq. 1):
 *   Bn = Hash(Fstatic || Fdynamic || Sobj || Robj || Bn-1 || ts)
 *
 * Tamper evidence (Eq. 2):
 *   Bn != B'n  if any element of Fstatic, Fdynamic, Sobj, or Robj changes.
 *
 * Rejection rule (Eq. 4):
 *   forall F', F' != F  =>  VerifyBlockchain(Bn, F') = Reject
 */
contract PDFDocumentValidator {

    // -----------------------------------------------------------------------
    // Data structures matching the paper's formal entities
    // -----------------------------------------------------------------------

    /**
     * @dev Sobj = {BrowserID, ComputerID, FingerprintID, userID, authToken, ipAddresses}
     *      Algorithm 1: parseSenderInformation(S, ts)
     */
    struct SenderObject {
        bytes32 browserID;
        bytes32 computerID;
        bytes32 fingerprintID;
        bytes32 userID;
        bytes32 authToken;
        bytes32 ipAddresses;
    }

    /**
     * @dev Robj = {ComputerID, FingerprintID, userID, authToken, ipAddresses}
     *      Algorithm 2: parseReceiverInfo(R, ts)
     */
    struct ReceiverObject {
        bytes32 computerID;
        bytes32 fingerprintID;
        bytes32 userID;
        bytes32 authToken;
        bytes32 ipAddresses;
    }

    /**
     * @dev Fstatic = {CreationTime, ModificationTime, Author, Size}
     *      Algorithm 3: parseFileStaticInformation(F, ts)
     */
    struct FileStaticInfo {
        bytes32 creationTime;
        bytes32 modificationTime;
        bytes32 author;
        bytes32 fileSize;
    }

    /**
     * @dev Fdynamic = {Catalog, Pages, PageContents, Fonts, Metadata}
     *      Algorithm 4: parseFileDynamicInformation(F, Fobj, ts)
     */
    struct FileDynamicInfo {
        bytes32 catalogHash;
        bytes32 pagesHash;
        bytes32 pageContentsHash;
        bytes32 fontsHash;
        bytes32 metadataHash;
    }

    /**
     * @dev Full document record stored on-chain.
     *      Algorithm 5: sharePDF(F, S, R, ts) => addBlockToBlockchain(Bn)
     */
    struct DocumentRecord {
        bytes32 staticHash;       // Hash(Fstatic)
        bytes32 dynamicHash;      // Hash(Fdynamic)
        bytes32 senderHash;       // Hash(Sobj)
        bytes32 receiverHash;     // Hash(Robj)
        bytes32 blockHash;        // Bn = Hash(Fstatic||Fdynamic||Sobj||Robj||Bn-1||ts)
        bytes32 prevBlockHash;    // Bn-1
        uint256 timestamp;        // ts
        address registeredBy;
        bool    exists;
        bool    isValid;
        uint256 updateCount;      // Integrity check: legitimate doc updated only once
    }

    // -----------------------------------------------------------------------
    // State
    // -----------------------------------------------------------------------

    mapping(bytes32 => DocumentRecord) public documents;
    mapping(address => bool)           public admins;
    bytes32 public lastBlockHash;
    uint256 public documentCount;
    uint256 public shadowAttackCount;

    // -----------------------------------------------------------------------
    // Events  (full audit trail — Auditability requirement)
    // -----------------------------------------------------------------------

    event DocumentRegistered(
        bytes32 indexed docHash,
        address indexed registeredBy,
        uint256 timestamp,
        bytes32 prevBlockHash
    );
    event DocumentValidated(
        bytes32 indexed docHash,
        bool    isDuplicate,
        bool    isAuthentic
    );
    event ShadowAttackDetected(
        bytes32 indexed docHash,
        address indexed detectedBy,
        uint256 timestamp,
        string  reason
    );
    event AdminAdded(address indexed admin);
    event AdminRemoved(address indexed admin);

    // -----------------------------------------------------------------------
    // Access control
    // -----------------------------------------------------------------------

    modifier onlyAdmin() {
        require(admins[msg.sender], "PDFValidator: caller is not an admin");
        _;
    }

    constructor() {
        admins[msg.sender] = true;
        lastBlockHash = bytes32(0);
        documentCount = 0;
        shadowAttackCount = 0;
    }

    function addAdmin(address _admin) external onlyAdmin {
        admins[_admin] = true;
        emit AdminAdded(_admin);
    }

    function removeAdmin(address _admin) external onlyAdmin {
        require(_admin != msg.sender, "PDFValidator: cannot remove yourself");
        admins[_admin] = false;
        emit AdminRemoved(_admin);
    }

    // -----------------------------------------------------------------------
    // Hashing helpers
    // -----------------------------------------------------------------------

    /**
     * @notice Hash a SenderObject into a single bytes32.
     *         Corresponds to hashing Sobj in Eq. 1.
     */
    function hashSender(SenderObject calldata s) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            s.browserID,
            s.computerID,
            s.fingerprintID,
            s.userID,
            s.authToken,
            s.ipAddresses
        ));
    }

    /**
     * @notice Hash a ReceiverObject into a single bytes32.
     *         Corresponds to hashing Robj in Eq. 1.
     */
    function hashReceiver(ReceiverObject calldata r) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            r.computerID,
            r.fingerprintID,
            r.userID,
            r.authToken,
            r.ipAddresses
        ));
    }

    /**
     * @notice Hash FileStaticInfo into a single bytes32.
     *         Corresponds to hashing Fstatic in Eq. 1.
     */
    function hashStatic(FileStaticInfo calldata f) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            f.creationTime,
            f.modificationTime,
            f.author,
            f.fileSize
        ));
    }

    /**
     * @notice Hash FileDynamicInfo into a single bytes32.
     *         Corresponds to hashing Fdynamic in Eq. 1.
     */
    function hashDynamic(FileDynamicInfo calldata f) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            f.catalogHash,
            f.pagesHash,
            f.pageContentsHash,
            f.fontsHash,
            f.metadataHash
        ));
    }

    /**
     * @notice Compute block hash Bn = Hash(Fstatic||Fdynamic||Sobj||Robj||Bn-1||ts)
     *         This is the core formula (Eq. 1) from the paper.
     */
    function computeBlockHash(
        bytes32 staticHash,
        bytes32 dynamicHash,
        bytes32 senderHash,
        bytes32 receiverHash,
        bytes32 prevBlockHash,
        uint256 timestamp
    ) public pure returns (bytes32) {
        return keccak256(abi.encodePacked(
            staticHash,
            dynamicHash,
            senderHash,
            receiverHash,
            prevBlockHash,
            timestamp
        ));
    }

    // -----------------------------------------------------------------------
    // Algorithm 5: sharePDF  — Block Construction + addBlockToBlockchain
    // -----------------------------------------------------------------------

    /**
     * @notice Register a new PDF document on the blockchain (sender side).
     *         Implements Algorithm 5 steps 1-5.
     * @param staticHash  Hash of Fstatic (output of Algorithm 3)
     * @param dynamicHash Hash of Fdynamic (output of Algorithm 4)
     * @param senderHash  Hash of Sobj    (output of Algorithm 1)
     * @param receiverHash Hash of Robj   (output of Algorithm 2)
     * @return docHash The block hash Bn stored for this document.
     */
    function registerDocument(
        bytes32 staticHash,
        bytes32 dynamicHash,
        bytes32 senderHash,
        bytes32 receiverHash
    ) external onlyAdmin returns (bytes32 docHash) {
        uint256 ts = block.timestamp;

        // Eq. 1: Bn = Hash(Fstatic || Fdynamic || Sobj || Robj || Bn-1 || ts)
        docHash = computeBlockHash(
            staticHash,
            dynamicHash,
            senderHash,
            receiverHash,
            lastBlockHash,
            ts
        );

        require(!documents[docHash].exists, "PDFValidator: document already registered");

        documents[docHash] = DocumentRecord({
            staticHash:   staticHash,
            dynamicHash:  dynamicHash,
            senderHash:   senderHash,
            receiverHash: receiverHash,
            blockHash:    docHash,
            prevBlockHash: lastBlockHash,
            timestamp:    ts,
            registeredBy: msg.sender,
            exists:       true,
            isValid:      true,
            updateCount:  1
        });

        lastBlockHash = docHash;
        documentCount++;

        emit DocumentRegistered(docHash, msg.sender, ts, documents[docHash].prevBlockHash);
        return docHash;
    }

    // -----------------------------------------------------------------------
    // Validation Logic (Receiver side)  — Eq. 4 enforcement
    // -----------------------------------------------------------------------

    /**
     * @notice Duplicate-hash check (smart contract from paper, lines 1-14).
     *         A hash already in the mapping is a legitimate document;
     *         an unknown hash signals a shadow attack.
     * @param documentHash The Bn computed from the received PDF.
     * @return isLegitimate true if the document was previously registered.
     */
    function validateDocumentHash(bytes32 documentHash) external onlyAdmin returns (bool isLegitimate) {
        bool isDuplicate = documents[documentHash].exists;

        if (!isDuplicate) {
            shadowAttackCount++;
            emit ShadowAttackDetected(
                documentHash,
                msg.sender,
                block.timestamp,
                "Hash not found in blockchain — shadow attack suspected"
            );
            emit DocumentValidated(documentHash, false, false);
            return false;
        }

        // Integrity check: document should not have been updated more than once
        if (documents[documentHash].updateCount > 1) {
            shadowAttackCount++;
            emit ShadowAttackDetected(
                documentHash,
                msg.sender,
                block.timestamp,
                "Document updated more than once — tampering detected"
            );
            emit DocumentValidated(documentHash, true, false);
            return false;
        }

        emit DocumentValidated(documentHash, true, documents[documentHash].isValid);
        return documents[documentHash].isValid;
    }

    /**
     * @notice Full object-level integrity check (Eq. 4).
     *         Verifies that every extracted property matches the stored record.
     *         Any mismatch => shadow attack => Reject.
     * @param docHash     The Bn to look up.
     * @param staticHash  Hash of Fstatic recomputed from received PDF.
     * @param dynamicHash Hash of Fdynamic recomputed from received PDF.
     * @param senderHash  Hash of Sobj recomputed from session.
     * @param receiverHash Hash of Robj recomputed from session.
     * @return isAuthentic true only when all four hashes match the stored record.
     */
    function validateDocumentIntegrity(
        bytes32 docHash,
        bytes32 staticHash,
        bytes32 dynamicHash,
        bytes32 senderHash,
        bytes32 receiverHash
    ) external onlyAdmin returns (bool isAuthentic) {
        DocumentRecord storage record = documents[docHash];

        if (!record.exists) {
            shadowAttackCount++;
            emit ShadowAttackDetected(
                docHash,
                msg.sender,
                block.timestamp,
                "Document not registered — shadow attack"
            );
            emit DocumentValidated(docHash, false, false);
            return false;
        }

        // Eq. 4: forall F', F' != F => Reject
        isAuthentic = (
            record.staticHash   == staticHash   &&
            record.dynamicHash  == dynamicHash  &&
            record.senderHash   == senderHash   &&
            record.receiverHash == receiverHash
        );

        if (!isAuthentic) {
            shadowAttackCount++;
            emit ShadowAttackDetected(
                docHash,
                msg.sender,
                block.timestamp,
                "Object-level hash mismatch — shadow content detected"
            );
        }

        emit DocumentValidated(docHash, true, isAuthentic);
        return isAuthentic;
    }

    // -----------------------------------------------------------------------
    // Read helpers
    // -----------------------------------------------------------------------

    function getDocument(bytes32 docHash)
        external
        view
        returns (DocumentRecord memory)
    {
        require(documents[docHash].exists, "PDFValidator: document not found");
        return documents[docHash];
    }

    function getDocumentCount() external view returns (uint256) {
        return documentCount;
    }

    function getShadowAttackCount() external view returns (uint256) {
        return shadowAttackCount;
    }

    function isAdmin(address addr) external view returns (bool) {
        return admins[addr];
    }
}
