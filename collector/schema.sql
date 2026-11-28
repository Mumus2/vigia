-- SPDX-License-Identifier: Apache-2.0
-- VIGIA collector — MySQL schema.
--
-- The Python reference store (vigia_collector/storage.py) uses SQLite with the
-- same logical layout; this file is the production MySQL DDL. The append-only
-- guarantee is enforced here with triggers that reject UPDATE and DELETE, in
-- addition to the application never exposing a mutator.

CREATE DATABASE IF NOT EXISTS vigia CHARACTER SET utf8mb4;
USE vigia;

-- Raw observations emitted by the sensor (one row per observed LSA).
CREATE TABLE IF NOT EXISTS lsa_observations (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    logical_t     BIGINT UNSIGNED NOT NULL,   -- sensor monotonic counter
    received_at   DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    src           VARBINARY(16)   NOT NULL,    -- source IP (packed)
    area          INT UNSIGNED    NOT NULL,
    lsa_type      TINYINT UNSIGNED NOT NULL,
    link_state_id INT UNSIGNED    NOT NULL,
    adv_router    INT UNSIGNED    NOT NULL,
    seq           INT             NOT NULL,    -- signed per RFC 2328
    age           SMALLINT UNSIGNED NOT NULL,
    cksum         SMALLINT UNSIGNED NOT NULL,
    cksum_ok      BOOLEAN         NOT NULL,
    digest        BINARY(32)      NOT NULL,    -- sha256(LSA minus age)
    events        INT UNSIGNED    NOT NULL,
    PRIMARY KEY (id),
    KEY idx_identity (adv_router, lsa_type, link_state_id, seq),
    KEY idx_digest (digest)
) ENGINE=InnoDB;

-- Signed origin attestations received out of band.
CREATE TABLE IF NOT EXISTS attestations (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    received_at   DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    adv_router    INT UNSIGNED    NOT NULL,
    lsa_type      TINYINT UNSIGNED NOT NULL,
    link_state_id INT UNSIGNED    NOT NULL,
    seq           INT             NOT NULL,
    digest        BINARY(32)      NOT NULL,
    pubkey        BINARY(32)      NOT NULL,
    sig           BINARY(64)      NOT NULL,
    verified      BOOLEAN         NOT NULL,
    PRIMARY KEY (id),
    KEY idx_identity (adv_router, lsa_type, link_state_id, seq, digest)
) ENGINE=InnoDB;

-- Detection alerts.
CREATE TABLE IF NOT EXISTS alerts (
    id            BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    raised_at     DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    kind          VARCHAR(48)     NOT NULL,
    severity      ENUM('info','warning','critical') NOT NULL,
    adv_router    INT UNSIGNED    NOT NULL,
    lsa_type      TINYINT UNSIGNED NOT NULL,
    link_state_id INT UNSIGNED    NOT NULL,
    seq           INT             NOT NULL,
    detail        TEXT            NOT NULL,
    observation_t BIGINT UNSIGNED NOT NULL,
    PRIMARY KEY (id),
    KEY idx_kind (kind),
    KEY idx_severity (severity)
) ENGINE=InnoDB;

-- Append-only, hash-chained log. Each row commits to a payload; prev_hash +
-- entry_hash form the chain, and the Merkle root over payloads is signed below.
CREATE TABLE IF NOT EXISTS log_entries (
    seqno      BIGINT UNSIGNED NOT NULL,
    kind       VARCHAR(16)     NOT NULL,       -- 'obs' | 'att' | 'alert'
    payload    LONGBLOB        NOT NULL,
    prev_hash  BINARY(32)      NOT NULL,
    entry_hash BINARY(32)      NOT NULL,
    created_at DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (seqno)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS signed_tree_heads (
    id         BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
    tree_size  BIGINT UNSIGNED NOT NULL,
    root       BINARY(32)      NOT NULL,
    sig        BINARY(64)      NOT NULL,       -- Ed25519 over (size || root)
    created_at DATETIME(6)     NOT NULL DEFAULT CURRENT_TIMESTAMP(6),
    PRIMARY KEY (id)
) ENGINE=InnoDB;

-- Enforce append-only on the log at the database layer.
DELIMITER //
CREATE TRIGGER log_entries_no_update BEFORE UPDATE ON log_entries
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'log_entries is append-only';
END//
CREATE TRIGGER log_entries_no_delete BEFORE DELETE ON log_entries
FOR EACH ROW
BEGIN
    SIGNAL SQLSTATE '45000' SET MESSAGE_TEXT = 'log_entries is append-only';
END//
DELIMITER ;
