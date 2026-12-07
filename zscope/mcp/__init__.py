"""Local MCP-style access to Z-SCOPE resources, prompts, and tools."""

def __getattr__(name):
    if name == "ZScopeMcpProvider":
        from .provider import ZScopeMcpProvider
        return ZScopeMcpProvider
    raise AttributeError(name)

__all__ = ["ZScopeMcpProvider"]
