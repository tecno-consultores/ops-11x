-- SPDX-License-Identifier: MIT
-- REQ-057: Clean anonymized staging SQL fixture (synthetic *.example emails, zero PII).
INSERT INTO users (id, email, national_id, card_last4) VALUES
  (1, 'user_8a9f@masked.example', 'MASKED-0001', '0000'),
  (2, 'user_4c2d@staging.test', 'MASKED-0002', '0000');
