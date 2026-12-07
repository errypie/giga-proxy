"""GigaCode Proxy: OpenAI-совместимая прослойка к модели GigaCode без CLI и десктопа."""
from .auth import AuthError, Profile, StateFile, TokenManager, normalize_base

__version__ = "0.1.0"
__all__ = ["AuthError", "Profile", "StateFile", "TokenManager", "normalize_base", "__version__"]
