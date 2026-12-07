"""seqfilter - fast early-decision row filter for delimited text."""

__version__ = "0.13.0"
__all__ = ["Filter", "FilterError", "__version__"]


def __getattr__(name):          # lazy, so the command-line fast path stays light
    if name in ("Filter", "FilterError"):
        from . import core
        return getattr(core, name)
    raise AttributeError(name)
