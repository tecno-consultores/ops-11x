-- SPDX-License-Identifier: MIT
-- REQ-057: Degraded staging SQL fixture containing synthetic unmasked PII patterns.
INSERT INTO users (id, email, ssn, card_number) VALUES
  (1, 'leaked.user@corp-test.io', '123-45-6789', '4532-0151-1283-0366');
