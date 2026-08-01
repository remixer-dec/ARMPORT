"""Errors with stable user-facing exit semantics."""


class ArmportError(Exception):
    """Base error for expected pipeline failures."""


class DependencyError(ArmportError):
    """A required runtime dependency is unavailable."""


class InputError(ArmportError):
    """Input data is invalid or unsupported."""


class ProviderError(ArmportError):
    """The model provider failed or returned an invalid response."""


class ToolchainError(ArmportError):
    """The assembler or linker is missing or failed."""

