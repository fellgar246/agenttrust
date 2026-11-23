"""Synthetic credentials in the formats of real ones.

They are assembled from pieces so secret scanners do not flag this repository.
"""

from __future__ import annotations

_BODY = "Q7f" + "x9K2m" + "Lp4R8t" + "Z1w" + "V6n" + "B3cD"  # 24 mixed characters

OPENAI = "sk-" + "proj-" + _BODY
ANTHROPIC = "sk-" + "ant-" + "api03-" + _BODY
AWS = "AK" + "IA" + "Q7FX9K2MLP4R8TZ1"
GITHUB = "gh" + "p_" + _BODY + "a1B2c3D4e5F6"
SLACK = "xo" + "xb-" + "1234567890-" + _BODY
GOOGLE = "AI" + "za" + _BODY + "Q7fx9K2mLp4"
STRIPE = "sk" + "_live_" + _BODY
HUGGING_FACE = "hf" + "_" + _BODY + "Q7fx9K2mLp"
PRIVATE_KEY = "-----BEGIN " + "RSA PRIVATE" + " KEY-----"
RANDOM_TOKEN = "Zq81Lm" + "Xv3Kp9" + "Tr2Wb7" + "Ny4Hc6" + "Gd5Fs0"
