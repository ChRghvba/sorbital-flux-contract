;; sorbital-sync-protocol

;; Central Authority Definition
(define-constant flux-administrator tx-sender)

;; System Response Constants
(define-constant FLUX_ADMIN_REQUIRED (err u300))
(define-constant FLUX_RECORD_MISSING (err u301))
(define-constant FLUX_ID_CONFLICT (err u302))
(define-constant FLUX_DATA_INVALID (err u303))
(define-constant FLUX_SIZE_VIOLATION (err u304))
(define-constant FLUX_ACCESS_DENIED (err u305))
(define-constant FLUX_IDENTITY_MISMATCH (err u306))
(define-constant FLUX_LABEL_ERROR (err u307))
(define-constant FLUX_PERMISSION_ERROR (err u308))

;; Global State Variables
(define-data-var total-flux-entries uint u0)

;; Primary Storage Maps
(define-map flux-data-vault
  { entry-id: uint }
  {
    data-title: (string-ascii 64),
    creator-address: principal,
    payload-size: uint,
    creation-block: uint,
    description-text: (string-ascii 128),
    category-labels: (list 10 (string-ascii 32))
  }
)

;; Access Control Matrix
(define-map viewer-permissions
  { entry-id: uint, viewer-address: principal }
  { can-access: bool }
)

;; Validation Functions

;; Check if flux entry exists in system
(define-private (flux-entry-exists? (entry-id uint))
  (is-some (map-get? flux-data-vault { entry-id: entry-id }))
)

;; Verify creator identity for given entry
(define-private (validate-creator-identity (entry-id uint) (check-address principal))
  (match (map-get? flux-data-vault { entry-id: entry-id })
    entry-info (is-eq (get creator-address entry-info) check-address)
    false
  )
)

;; Get payload size for specific entry
(define-private (get-entry-payload-size (entry-id uint))
  (default-to u0
    (get payload-size
      (map-get? flux-data-vault { entry-id: entry-id })
    )
  )
)

;; Validate single category label format
(define-private (validate-single-label (label-item (string-ascii 32)))
  (and 
    (> (len label-item) u0)
    (< (len label-item) u33)
  )
)

;; Validate entire label collection
(define-private (validate-label-collection (label-set (list 10 (string-ascii 32))))
  (and
    (> (len label-set) u0)
    (<= (len label-set) u10)
    (is-eq (len (filter validate-single-label label-set)) (len label-set))
  )
)

;; Public Interface Functions

;; Create new flux data entry
(define-public (register-flux-entry 
  (data-title (string-ascii 64))
  (payload-size uint)
  (description-text (string-ascii 128))
  (category-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (new-entry-id (+ (var-get total-flux-entries) u1))
    )
    ;; Input validation checks
    (asserts! (> (len data-title) u0) FLUX_DATA_INVALID)
    (asserts! (< (len data-title) u65) FLUX_DATA_INVALID)
    (asserts! (> payload-size u0) FLUX_SIZE_VIOLATION)
    (asserts! (< payload-size u1000000000) FLUX_SIZE_VIOLATION)
    (asserts! (> (len description-text) u0) FLUX_DATA_INVALID)
    (asserts! (< (len description-text) u129) FLUX_DATA_INVALID)
    (asserts! (validate-label-collection category-labels) FLUX_LABEL_ERROR)

    ;; Store entry in primary vault
    (map-insert flux-data-vault
      { entry-id: new-entry-id }
      {
        data-title: data-title,
        creator-address: tx-sender,
        payload-size: payload-size,
        creation-block: block-height,
        description-text: description-text,
        category-labels: category-labels
      }
    )

    ;; Grant creator access permissions
    (map-insert viewer-permissions
      { entry-id: new-entry-id, viewer-address: tx-sender }
      { can-access: true }
    )

    ;; Update global counter
    (var-set total-flux-entries new-entry-id)
    (ok new-entry-id)
  )
)

;; Modify existing flux entry parameters
(define-public (update-flux-parameters 
  (entry-id uint)
  (new-data-title (string-ascii 64))
  (new-payload-size uint)
  (new-description-text (string-ascii 128))
  (new-category-labels (list 10 (string-ascii 32)))
)
  (let
    (
      (current-entry (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    ;; Authorization and validation
    (asserts! (flux-entry-exists? entry-id) FLUX_RECORD_MISSING)
    (asserts! (is-eq (get creator-address current-entry) tx-sender) FLUX_ACCESS_DENIED)
    (asserts! (> (len new-data-title) u0) FLUX_DATA_INVALID)
    (asserts! (< (len new-data-title) u65) FLUX_DATA_INVALID)
    (asserts! (> new-payload-size u0) FLUX_SIZE_VIOLATION)
    (asserts! (< new-payload-size u1000000000) FLUX_SIZE_VIOLATION)
    (asserts! (> (len new-description-text) u0) FLUX_DATA_INVALID)
    (asserts! (< (len new-description-text) u129) FLUX_DATA_INVALID)
    (asserts! (validate-label-collection new-category-labels) FLUX_LABEL_ERROR)

    ;; Update entry with new parameters
    (map-set flux-data-vault
      { entry-id: entry-id }
      (merge current-entry { 
        data-title: new-data-title, 
        payload-size: new-payload-size, 
        description-text: new-description-text, 
        category-labels: new-category-labels 
      })
    )
    (ok true)
  )
)

;; Transfer ownership to different address
(define-public (transfer-flux-ownership (entry-id uint) (new-owner principal))
  (let
    (
      (entry-data (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    ;; Verify permissions and update ownership
    (asserts! (flux-entry-exists? entry-id) FLUX_RECORD_MISSING)
    (asserts! (is-eq (get creator-address entry-data) tx-sender) FLUX_ACCESS_DENIED)

    ;; Update creator address in vault
    (map-set flux-data-vault
      { entry-id: entry-id }
      (merge entry-data { creator-address: new-owner })
    )
    (ok true)
  )
)

;; Grant access permissions to viewer
(define-public (authorize-flux-viewer (entry-id uint) (viewer-principal principal))
  (let
    (
      (entry-info (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    ;; Permission checks
    (asserts! (flux-entry-exists? entry-id) FLUX_RECORD_MISSING)
    (asserts! (is-eq (get creator-address entry-info) tx-sender) FLUX_ACCESS_DENIED)
    (ok true)
  )
)

;; Remove viewer access permissions
(define-public (revoke-flux-viewer (entry-id uint) (revoke-viewer principal))
  (let
    (
      (entry-info (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    ;; Security validations
    (asserts! (flux-entry-exists? entry-id) FLUX_RECORD_MISSING)
    (asserts! (is-eq (get creator-address entry-info) tx-sender) FLUX_ACCESS_DENIED)
    (asserts! (not (is-eq revoke-viewer (get creator-address entry-info))) FLUX_PERMISSION_ERROR)

    ;; Update permission matrix
    (map-set viewer-permissions
      { entry-id: entry-id, viewer-address: revoke-viewer }
      { can-access: false }
    )
    (ok true)
  )
)

;; Data Retrieval Functions

;; Get category labels for entry
(define-public (retrieve-flux-labels (entry-id uint))
  (let
    (
      (entry-info (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    (ok (get category-labels entry-info))
  )
)

;; Get creator address for entry
(define-public (retrieve-flux-creator (entry-id uint))
  (let
    (
      (entry-info (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    (ok (get creator-address entry-info))
  )
)

;; Get creation block for entry
(define-public (retrieve-creation-timestamp (entry-id uint))
  (let
    (
      (entry-info (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    (ok (get creation-block entry-info))
  )
)

;; Get payload size for entry
(define-public (retrieve-payload-metrics (entry-id uint))
  (let
    (
      (entry-info (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    (ok (get payload-size entry-info))
  )
)

;; Get description text for entry  
(define-public (retrieve-flux-description (entry-id uint))
  (let
    (
      (entry-info (unwrap! (map-get? flux-data-vault { entry-id: entry-id }) FLUX_RECORD_MISSING))
    )
    (ok (get description-text entry-info))
  )
)

;; System Statistics and Access Control

;; Get total number of flux entries
(define-public (get-flux-entry-count)
  (ok (var-get total-flux-entries))
)

;; Verify viewer access permissions
(define-public (verify-viewer-access (entry-id uint) (check-viewer principal))
  (let
    (
      (permission-info (unwrap! (map-get? viewer-permissions { entry-id: entry-id, viewer-address: check-viewer }) FLUX_PERMISSION_ERROR))
    )
    (ok (get can-access permission-info))
  )
)

