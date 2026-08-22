"""BRIDGE Broker-side persistent state: device registry + upstream store (JSON files)."""
import json
import os


class Registry:
    def __init__(self, var):
        self.var = var

    def _load(self, name, default):
        p = os.path.join(self.var, name)
        return json.load(open(p)) if os.path.exists(p) else default

    def _save(self, name, obj):
        with open(os.path.join(self.var, name), "w") as f:
            json.dump(obj, f, indent=2)

    def devices(self):
        return self._load("registry.json", {})

    def add_device(self, id_i, pk_i):
        d = self.devices()
        d[id_i] = {"pk_i": pk_i}
        self._save("registry.json", d)

    def upstreams(self):
        return self._load("upstreams.json", {})

    def accept_upstream(self, pid, ver, H_U, path):
        u = self.upstreams()
        u.setdefault(pid, {})
        u[pid][str(ver)] = {"H_U": H_U, "path": path}
        self._save("upstreams.json", u)

    def max_ver(self, pid):
        u = self.upstreams().get(pid, {})
        return max((int(v) for v in u), default=0)
