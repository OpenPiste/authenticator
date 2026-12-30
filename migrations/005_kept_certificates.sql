-- SPDX-License-Identifier: MIT
-- Copyright (c) 2026 Piet Wauters
-- A device_id that is paired again is usually the same device, but can be another one: the
-- operator decides whether its old certificate is revoked. Set when they keep it.
ALTER TABLE tier_a_certificates ADD COLUMN kept_at TEXT;
