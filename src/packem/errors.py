"""Exceptions raised by PACKeM."""


class PackemError(Exception):
    """Base class for all PACKeM errors."""


class FormatError(PackemError):
    """Input is malformed or not what PACKeM expects."""


class EvidenceError(PackemError):
    """Evidence failed structural, signature, chain or policy checks."""


class DecryptionError(PackemError):
    """The artifact could not be opened with the given recipient key."""


class BindingError(PackemError):
    """The decrypted key does not match the attested key."""


class PolicyError(PackemError):
    """The artifact is well formed but violates the Relying Party's policy."""
