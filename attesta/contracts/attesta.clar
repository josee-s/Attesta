;; Minimal Verifiable Credential System
;; W3C-compatible credential issuance and verification

;; <CHANGE> Renamed error constants to consistent error-* format
(define-constant error-not-found (err u404))
(define-constant error-unauthorized (err u401))
(define-constant error-invalid-params (err u400))
(define-constant error-already-exists (err u409))
(define-constant error-expired (err u410))
(define-constant error-revoked (err u411))
(define-constant error-inactive (err u412))

;; <CHANGE> Renamed data maps to consistent registry format
(define-map issuer-registry
  { issuer-principal-id: (string-ascii 64) }
  {
    issuer-name: (string-utf8 64),
    owner-address: principal,
    is-active: bool,
    registration-block-height: uint
  }
)

(define-map schema-registry
  { schema-principal-id: (string-ascii 64) }
  {
    schema-name: (string-utf8 64),
    issuer-principal-ref: (string-ascii 64),
    field-list: (list 10 (string-ascii 32)),
    creation-block-height: uint
  }
)

(define-map credential-registry
  { credential-principal-id: (string-ascii 64) }
  {
    holder-principal-id: (string-ascii 64),
    issuer-principal-ref: (string-ascii 64),
    schema-principal-ref: (string-ascii 64),
    content-hash: (buff 32),
    issuance-block-height: uint,
    expiration-block-height: (optional uint),
    current-status: (string-ascii 16)
  }
)

(define-map holder-registry
  { holder-principal-id: (string-ascii 64) }
  {
    owner-address: principal,
    total-credentials: uint,
    registration-block-height: uint
  }
)

(define-map verification-registry
  { verification-record-id: uint }
  {
    verifier-address: principal,
    credential-principal-ref: (string-ascii 64),
    verification-block-height: uint,
    verification-result: bool
  }
)

;; <CHANGE> Renamed counter variable for clarity
(define-data-var next-verification-record-id uint u0)

;; Core functions

;; Register issuer
(define-public (register-issuer (issuer-principal-id (string-ascii 64)) (issuer-name (string-utf8 64)))
  (begin
    ;; Validate inputs
    (asserts! (and (> (len issuer-principal-id) u7) (< (len issuer-principal-id) u65)) error-invalid-params)
    (asserts! (and (> (len issuer-name) u0) (< (len issuer-name) u65)) error-invalid-params)
    (asserts! (is-none (map-get? issuer-registry { issuer-principal-id: issuer-principal-id })) error-already-exists)
    
    ;; Create issuer
    (map-set issuer-registry
      { issuer-principal-id: issuer-principal-id }
      {
        issuer-name: issuer-name,
        owner-address: tx-sender,
        is-active: true,
        registration-block-height: block-height
      }
    )
    (ok issuer-principal-id)
  )
)

;; Create schema
(define-public (create-schema 
                (schema-principal-id (string-ascii 64))
                (schema-name (string-utf8 64))
                (issuer-principal-ref (string-ascii 64))
                (field-list (list 10 (string-ascii 32))))
  (let ((issuer-data (unwrap! (map-get? issuer-registry { issuer-principal-id: issuer-principal-ref }) error-not-found)))
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) error-unauthorized)
    (asserts! (get is-active issuer-data) error-inactive)
    (asserts! (> (len field-list) u0) error-invalid-params)
    (asserts! (is-none (map-get? schema-registry { schema-principal-id: schema-principal-id })) error-already-exists)
    
    ;; Create schema
    (map-set schema-registry
      { schema-principal-id: schema-principal-id }
      {
        schema-name: schema-name,
        issuer-principal-ref: issuer-principal-ref,
        field-list: field-list,
        creation-block-height: block-height
      }
    )
    (ok schema-principal-id)
  )
)

;; Register subject
(define-public (register-subject (holder-principal-id (string-ascii 64)))
  (begin
    ;; Validate
    (asserts! (and (> (len holder-principal-id) u7) (< (len holder-principal-id) u65)) error-invalid-params)
    (asserts! (is-none (map-get? holder-registry { holder-principal-id: holder-principal-id })) error-already-exists)
    
    ;; Create subject
    (map-set holder-registry
      { holder-principal-id: holder-principal-id }
      {
        owner-address: tx-sender,
        total-credentials: u0,
        registration-block-height: block-height
      }
    )
    (ok holder-principal-id)
  )
)

;; Issue credential
(define-public (issue-credential
                (credential-principal-id (string-ascii 64))
                (holder-principal-ref (string-ascii 64))
                (issuer-principal-ref (string-ascii 64))
                (schema-principal-ref (string-ascii 64))
                (content-hash (buff 32))
                (expiration-block-height (optional uint)))
  (let 
    ((issuer-data (unwrap! (map-get? issuer-registry { issuer-principal-id: issuer-principal-ref }) error-not-found))
     (schema-data (unwrap! (map-get? schema-registry { schema-principal-id: schema-principal-ref }) error-not-found))
     (holder-data (unwrap! (map-get? holder-registry { holder-principal-id: holder-principal-ref }) error-not-found)))
    
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) error-unauthorized)
    (asserts! (get is-active issuer-data) error-inactive)
    (asserts! (is-eq (get issuer-principal-ref schema-data) issuer-principal-ref) error-unauthorized)
    (asserts! (is-eq (len content-hash) u32) error-invalid-params)
    (asserts! (is-none (map-get? credential-registry { credential-principal-id: credential-principal-id })) error-already-exists)
    
    ;; Validate expiration
    (match expiration-block-height
      expiration-block (asserts! (> expiration-block block-height) error-invalid-params)
      true)
    
    ;; Issue credential
    (map-set credential-registry
      { credential-principal-id: credential-principal-id }
      {
        holder-principal-id: holder-principal-ref,
        issuer-principal-ref: issuer-principal-ref,
        schema-principal-ref: schema-principal-ref,
        content-hash: content-hash,
        issuance-block-height: block-height,
        expiration-block-height: expiration-block-height,
        current-status: "active"
      }
    )
    
    ;; Update subject count
    (map-set holder-registry
      { holder-principal-id: holder-principal-ref }
      (merge holder-data { total-credentials: (+ (get total-credentials holder-data) u1) })
    )
    
    (ok credential-principal-id)
  )
)

;; Revoke credential
(define-public (revoke-credential (credential-principal-id (string-ascii 64)))
  (let 
    ((credential-data (unwrap! (map-get? credential-registry { credential-principal-id: credential-principal-id }) error-not-found))
     (issuer-data (unwrap! (map-get? issuer-registry { issuer-principal-id: (get issuer-principal-ref credential-data) }) error-not-found)))
    
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) error-unauthorized)
    (asserts! (is-eq (get current-status credential-data) "active") error-invalid-params)
    
    ;; Revoke
    (map-set credential-registry
      { credential-principal-id: credential-principal-id }
      (merge credential-data { current-status: "revoked" })
    )
    (ok true)
  )
)

;; Verify credential
(define-public (verify-credential (credential-principal-id (string-ascii 64)) (verification-proof (buff 64)))
  (let 
    ((credential-data (unwrap! (map-get? credential-registry { credential-principal-id: credential-principal-id }) error-not-found))
     (issuer-data (unwrap! (map-get? issuer-registry { issuer-principal-id: (get issuer-principal-ref credential-data) }) error-not-found))
     (verification-record-id (var-get next-verification-record-id)))
    
    ;; Validate credential status
    (asserts! (is-eq (get current-status credential-data) "active") error-revoked)
    (asserts! (get is-active issuer-data) error-inactive)
    (asserts! (is-eq (len verification-proof) u64) error-invalid-params)
    
    ;; Check expiration
    (match (get expiration-block-height credential-data)
      expiration-block (asserts! (< block-height expiration-block) error-expired)
      true)
    
    ;; Record verification
    (map-set verification-registry
      { verification-record-id: verification-record-id }
      {
        verifier-address: tx-sender,
        credential-principal-ref: credential-principal-id,
        verification-block-height: block-height,
        verification-result: true
      }
    )
    
    ;; Increment counter
    (var-set next-verification-record-id (+ verification-record-id u1))
    (ok verification-record-id)
  )
)

;; Deactivate issuer
(define-public (deactivate-issuer (issuer-principal-id (string-ascii 64)))
  (let ((issuer-data (unwrap! (map-get? issuer-registry { issuer-principal-id: issuer-principal-id }) error-not-found)))
    ;; Validate
    (asserts! (is-eq tx-sender (get owner-address issuer-data)) error-unauthorized)
    (asserts! (get is-active issuer-data) error-invalid-params)
    
    ;; Deactivate
    (map-set issuer-registry { issuer-principal-id: issuer-principal-id } (merge issuer-data { is-active: false }))
    (ok true)
  )
)

;; Read-only functions

(define-read-only (get-issuer (issuer-principal-id (string-ascii 64)))
  (ok (unwrap! (map-get? issuer-registry { issuer-principal-id: issuer-principal-id }) error-not-found))
)

(define-read-only (get-schema (schema-principal-id (string-ascii 64)))
  (ok (unwrap! (map-get? schema-registry { schema-principal-id: schema-principal-id }) error-not-found))
)

(define-read-only (get-credential (credential-principal-id (string-ascii 64)))
  (ok (unwrap! (map-get? credential-registry { credential-principal-id: credential-principal-id }) error-not-found))
)

(define-read-only (get-subject (holder-principal-id (string-ascii 64)))
  (ok (unwrap! (map-get? holder-registry { holder-principal-id: holder-principal-id }) error-not-found))
)

(define-read-only (get-verification (verification-record-id uint))
  (ok (unwrap! (map-get? verification-registry { verification-record-id: verification-record-id }) error-not-found))
)

(define-read-only (check-credential-status (credential-principal-id (string-ascii 64)))
  (let ((credential-data (unwrap! (map-get? credential-registry { credential-principal-id: credential-principal-id }) error-not-found)))
    (if (not (is-eq (get current-status credential-data) "active"))
        (ok (get current-status credential-data))
        (match (get expiration-block-height credential-data)
          expiration-block (if (>= block-height expiration-block) (ok "expired") (ok "active"))
          (ok "active")))
  )
)

(define-read-only (is-issuer-active (issuer-principal-id (string-ascii 64)))
  (let ((issuer-data (unwrap! (map-get? issuer-registry { issuer-principal-id: issuer-principal-id }) error-not-found)))
    (ok (get is-active issuer-data))
  )
)

(define-read-only (credential-belongs-to-subject (credential-principal-ref (string-ascii 64)) (holder-principal-ref (string-ascii 64)))
  (let ((credential-data (unwrap! (map-get? credential-registry { credential-principal-id: credential-principal-ref }) error-not-found)))
    (ok (is-eq (get holder-principal-id credential-data) holder-principal-ref))
  )
)

(define-read-only (get-subject-credential-count (holder-principal-id (string-ascii 64)))
  (let ((holder-data (unwrap! (map-get? holder-registry { holder-principal-id: holder-principal-id }) error-not-found)))
    (ok (get total-credentials holder-data))
  )
)

(define-read-only (validate-issuer-control (issuer-principal-ref (string-ascii 64)) (caller-address principal))
  (let ((issuer-data (unwrap! (map-get? issuer-registry { issuer-principal-id: issuer-principal-ref }) error-not-found)))
    (ok (is-eq caller-address (get owner-address issuer-data)))
  )
)

(define-read-only (get-verification-counter)
  (ok (var-get next-verification-record-id))
)

(define-read-only (get-contract-info)
  (ok { version: "1.0.0", name: "Minimal-VC-System" })
)