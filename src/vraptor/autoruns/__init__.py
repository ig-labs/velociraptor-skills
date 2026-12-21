"""Shared Autoruns artifact identities."""

DEFAULT_AUTORUNS_ARTIFACT = "IG.Windows.Sysinternals.Autoruns"
BASE_AUTORUNS_ARTIFACT = "Windows.Sysinternals.Autoruns"
FILTERED_AUTORUNS_ARTIFACT = "Windows.Sysinternals.Autoruns.Filtered"
LEGACY_FILTERED_AUTORUNS_ARTIFACT = "IG.Windows.Sysinternals.Autoruns.Filtered"

COLLECTABLE_AUTORUNS_ARTIFACTS = (
    DEFAULT_AUTORUNS_ARTIFACT,
    BASE_AUTORUNS_ARTIFACT,
    FILTERED_AUTORUNS_ARTIFACT,
)
SUPPORTED_AUTORUNS_ARTIFACTS = (*COLLECTABLE_AUTORUNS_ARTIFACTS, LEGACY_FILTERED_AUTORUNS_ARTIFACT)

SIGNER_GUIDANCE = (
    "Report the Signer value as recorded. A blank or absent Signer leaves signature status unknown. "
    "An unverified signer means verification was inconclusive. Attribute a verified signer to the source. "
    "Call the file unsigned only when a source field explicitly reports no signature.\n"
)

HASH_KEY_GUIDANCE = (
    "The Autoruns GoldenDB HashKey identifies the normalized signer, image path and launch string. "
    "Only a separately collected file digest identifies the executable's contents.\n"
)
