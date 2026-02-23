import importlib, traceback
_REGISTRY = {}
MODULES = ["mitm","llmnr","cracker","traffic","wps"]
def load_all_modules(verbose=True):
    loaded, failed = [], []
    for name in MODULES:
        try:
            mod = importlib.import_module(f"modules.{name}")
            _REGISTRY[name] = mod; loaded.append(name)
        except Exception as e:
            failed.append((name, str(e)))
            if verbose: print(f"  [!] Module '{name}' failed: {e}")
    return loaded, failed
def get(name): return _REGISTRY.get(name)
def available(name): return name in _REGISTRY
