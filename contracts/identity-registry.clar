;; identity-registry.clar
;; Stores encrypted identity claims, manages attestations, and enables verifiable presentations

;; Constants
(define-constant contract-owner tx-sender)
(define-constant err-owner-only (err u100))
(define-constant err-not-found (err u101))
(define-constant err-unauthorized (err u102))
(define-constant err-already-exists (err u103))
(define-constant err-invalid-claim (err u104))
(define-constant err-not-verifier (err u105))
(define-constant err-expired (err u106))
(define-constant err-revoked (err u107))
(define-constant err-invalid-presentation (err u108))

;; Claim types
(define-constant claim-type-personal u1)
(define-constant claim-type-education u2)
(define-constant claim-type-employment u3)
(define-constant claim-type-credential u4)
(define-constant claim-type-custom u5)

;; Attestation status
(define-constant status-pending u0)
(define-constant status-verified u1)
(define-constant status-rejected u2)
(define-constant status-revoked u3)

;; Data Variables
(define-data-var identity-nonce uint u0)
(define-data-var claim-nonce uint u0)
(define-data-var attestation-nonce uint u0)
(define-data-var presentation-nonce uint u0)

;; Data Maps
(define-map identities
  principal
  {
    did: (string-ascii 64),
    created-at: uint,
    updated-at: uint,
    active: bool,
    claim-count: uint
  }
)

(define-map claims
  uint
  {
    identity: principal,
    claim-type: uint,
    encrypted-data: (string-utf8 1024),
    hash: (buff 32),
    created-at: uint,
    expires-at: uint,
    revoked: bool
  }
)

(define-map attestations
  uint
  {
    claim-id: uint,
    verifier: principal,
    status: uint,
    verified-at: uint,
    signature: (buff 65),
    notes: (string-utf8 256)
  }
)

(define-map verifiers
  principal
  {
    name: (string-utf8 128),
    authorized: bool,
    attestation-count: uint,
    added-at: uint
  }
)

(define-map presentations
  uint
  {
    identity: principal,
    claim-ids: (list 10 uint),
    verifier: principal,
    created-at: uint,
    expires-at: uint,
    used: bool
  }
)

(define-map identity-claims
  { identity: principal, index: uint }
  uint
)

(define-map claim-attestations
  { claim-id: uint, index: uint }
  uint
)

;; Read-only functions
(define-read-only (get-identity (identity principal))
  (map-get? identities identity)
)

(define-read-only (get-claim (claim-id uint))
  (map-get? claims claim-id)
)

(define-read-only (get-attestation (attestation-id uint))
  (map-get? attestations attestation-id)
)

(define-read-only (get-verifier (verifier principal))
  (map-get? verifiers verifier)
)

(define-read-only (get-presentation (presentation-id uint))
  (map-get? presentations presentation-id)
)

(define-read-only (is-verifier (address principal))
  (match (map-get? verifiers address)
    verifier (get authorized verifier)
    false
  )
)

(define-read-only (is-claim-valid (claim-id uint))
  (match (map-get? claims claim-id)
    claim
    (and
      (not (get revoked claim))
      (< stacks-block-height (get expires-at claim))
    )
    false
  )
)

(define-read-only (get-identity-claim (identity principal) (index uint))
  (map-get? identity-claims { identity: identity, index: index })
)

(define-read-only (get-claim-attestation (claim-id uint) (index uint))
  (map-get? claim-attestations { claim-id: claim-id, index: index })
)

;; Public functions
(define-public (register-identity (did (string-ascii 64)))
  (let
    (
      (existing (map-get? identities tx-sender))
    )
    (asserts! (is-none existing) err-already-exists)
    
    (map-set identities tx-sender
      {
        did: did,
        created-at: stacks-block-height,
        updated-at: stacks-block-height,
        active: true,
        claim-count: u0
      }
    )
    
    (var-set identity-nonce (+ (var-get identity-nonce) u1))
    (ok true)
  )
)

(define-public (add-claim
    (claim-type uint)
    (encrypted-data (string-utf8 1024))
    (hash (buff 32))
    (expires-at uint)
  )
  (let
    (
      (claim-id (var-get claim-nonce))
      (identity (unwrap! (map-get? identities tx-sender) err-not-found))
      (current-count (get claim-count identity))
    )
    (asserts! (get active identity) err-unauthorized)
    (asserts! (> expires-at stacks-block-height) err-invalid-claim)
    (asserts! (<= claim-type claim-type-custom) err-invalid-claim)
    
    (map-set claims claim-id
      {
        identity: tx-sender,
        claim-type: claim-type,
        encrypted-data: encrypted-data,
        hash: hash,
        created-at: stacks-block-height,
        expires-at: expires-at,
        revoked: false
      }
    )
    
    (map-set identity-claims
      { identity: tx-sender, index: current-count }
      claim-id
    )
    
    (map-set identities tx-sender
      (merge identity {
        claim-count: (+ current-count u1),
        updated-at: stacks-block-height
      })
    )
    
    (var-set claim-nonce (+ claim-id u1))
    (ok claim-id)
  )
)

(define-public (request-attestation (claim-id uint) (verifier principal))
  (let
    (
      (claim (unwrap! (map-get? claims claim-id) err-not-found))
      (attestation-id (var-get attestation-nonce))
    )
    (asserts! (is-eq (get identity claim) tx-sender) err-unauthorized)
    (asserts! (is-verifier verifier) err-not-verifier)
    (asserts! (is-claim-valid claim-id) err-invalid-claim)
    
    (map-set attestations attestation-id
      {
        claim-id: claim-id,
        verifier: verifier,
        status: status-pending,
        verified-at: u0,
        signature: 0x0000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000,
        notes: u""
      }
    )
    
    (var-set attestation-nonce (+ attestation-id u1))
    (ok attestation-id)
  )
)

(define-public (issue-attestation
    (attestation-id uint)
    (approved bool)
    (signature (buff 65))
    (notes (string-utf8 256))
  )
  (let
    (
      (attestation (unwrap! (map-get? attestations attestation-id) err-not-found))
      (claim (unwrap! (map-get? claims (get claim-id attestation)) err-not-found))
    )
    (asserts! (is-eq (get verifier attestation) tx-sender) err-unauthorized)
    (asserts! (is-eq (get status attestation) status-pending) err-unauthorized)
    (asserts! (is-claim-valid (get claim-id attestation)) err-invalid-claim)
    
    (map-set attestations attestation-id
      (merge attestation {
        status: (if approved status-verified status-rejected),
        verified-at: stacks-block-height,
        signature: signature,
        notes: notes
      })
    )
    
    (update-verifier-stats tx-sender)
    (ok true)
  )
)

(define-public (create-presentation
    (claim-ids (list 10 uint))
    (verifier principal)
    (expires-at uint)
  )
  (let
    (
      (presentation-id (var-get presentation-nonce))
      (identity (unwrap! (map-get? identities tx-sender) err-not-found))
    )
    (asserts! (get active identity) err-unauthorized)
    (asserts! (> expires-at stacks-block-height) err-invalid-presentation)
    (asserts! (> (len claim-ids) u0) err-invalid-presentation)
    
    (asserts! (fold check-claim-ownership claim-ids true) err-unauthorized)
    
    (map-set presentations presentation-id
      {
        identity: tx-sender,
        claim-ids: claim-ids,
        verifier: verifier,
        created-at: stacks-block-height,
        expires-at: expires-at,
        used: false
      }
    )
    
    (var-set presentation-nonce (+ presentation-id u1))
    (ok presentation-id)
  )
)

(define-public (verify-presentation (presentation-id uint))
  (let
    (
      (presentation (unwrap! (map-get? presentations presentation-id) err-not-found))
    )
    (asserts! (is-eq (get verifier presentation) tx-sender) err-unauthorized)
    (asserts! (not (get used presentation)) err-unauthorized)
    (asserts! (< stacks-block-height (get expires-at presentation)) err-expired)
    
    (map-set presentations presentation-id
      (merge presentation { used: true })
    )
    
    (ok {
      identity: (get identity presentation),
      claim-ids: (get claim-ids presentation),
      valid: true
    })
  )
)

(define-public (revoke-claim (claim-id uint))
  (let
    (
      (claim (unwrap! (map-get? claims claim-id) err-not-found))
    )
    (asserts! (is-eq (get identity claim) tx-sender) err-unauthorized)
    (asserts! (not (get revoked claim)) err-revoked)
    
    (map-set claims claim-id
      (merge claim { revoked: true })
    )
    
    (ok true)
  )
)

(define-public (add-verifier (verifier principal) (name (string-utf8 128)))
  (begin
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    (asserts! (is-none (map-get? verifiers verifier)) err-already-exists)
    
    (map-set verifiers verifier
      {
        name: name,
        authorized: true,
        attestation-count: u0,
        added-at: stacks-block-height
      }
    )
    
    (ok true)
  )
)

(define-public (remove-verifier (verifier principal))
  (let
    (
      (verifier-info (unwrap! (map-get? verifiers verifier) err-not-found))
    )
    (asserts! (is-eq tx-sender contract-owner) err-owner-only)
    
    (map-set verifiers verifier
      (merge verifier-info { authorized: false })
    )
    
    (ok true)
  )
)

(define-public (deactivate-identity)
  (let
    (
      (identity (unwrap! (map-get? identities tx-sender) err-not-found))
    )
    (map-set identities tx-sender
      (merge identity {
        active: false,
        updated-at: stacks-block-height
      })
    )
    
    (ok true)
  )
)

;; Private functions
(define-private (check-claim-ownership (claim-id uint) (prev-result bool))
  (if (not prev-result)
    false
    (match (map-get? claims claim-id)
      claim (is-eq (get identity claim) tx-sender)
      false
    )
  )
)

(define-private (update-verifier-stats (verifier principal))
  (match (map-get? verifiers verifier)
    verifier-info
    (map-set verifiers verifier
      (merge verifier-info {
        attestation-count: (+ (get attestation-count verifier-info) u1)
      })
    )
    false
  )
)

;; title: identity-registry
;; version:
;; summary:
;; description:

;; traits
;;

;; token definitions
;;

;; constants
;;

;; data vars
;;

;; data maps
;;

;; public functions
;;

;; read only functions
;;

;; private functions
;;

