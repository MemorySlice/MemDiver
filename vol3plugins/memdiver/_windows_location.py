"""Resolve one captured Windows virtual range to a physical address."""

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints
from volatility3.plugins.windows.pslist import PsList


def _contiguous_physical(layer, address, length, physical_layer):
    """Return a physical start only when every byte maps in order."""
    cursor = address
    physical_start = None
    for virtual, count, physical, mapped_count, below in layer.mapping(address, length):
        if virtual != cursor or below != physical_layer or count <= 0 or count != mapped_count:
            return None
        if physical_start is None:
            physical_start = physical
        if physical != physical_start + cursor - address:
            return None
        cursor += count
    return physical_start if cursor == address + length else None


class _WindowsLocation(interfaces.plugins.PluginInterface):
    """Report one contiguous virtual range backed by the Windows physical layer."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [
            requirements.ModuleRequirement(
                name="kernel", description="Windows kernel", architectures=["Intel32", "Intel64"]),
            requirements.IntRequirement(name="address", description="Virtual address"),
            requirements.IntRequirement(name="length", description="Byte length"),
            requirements.IntRequirement(name="process", description="Process ID", optional=True),
        ]

    def _rows(self):
        address = self.config["address"]
        length = self.config["length"]
        if not (0 <= address < address + length <= 2**64 and length <= 1024):
            return
        kernel = self.context.modules[self.config["kernel"]]
        layer = self.context.layers[kernel.layer_name]
        physical_layer = layer.config["memory_layer"]
        pid = self.config.get("process")
        try:
            if pid is not None:
                matches = PsList.list_processes(
                    self.context, kernel.name, PsList.create_pid_filter([pid]))
                first = next(matches, None)
                if first is None or next(matches, None) is not None:
                    return
                layer = self.context.layers[first.add_process_layer()]
            # Intel layers use masked virtual coordinates internally.
            masked = address & layer.address_mask
            if address not in (masked, layer.canonicalize(masked)):
                return
            physical = _contiguous_physical(layer, masked, length, physical_layer)
        except (exceptions.InvalidAddressException, ValueError):
            return
        if physical is not None:
            yield 0, (format_hints.Hex(physical),)

    def run(self):
        return renderers.TreeGrid([("Physical", format_hints.Hex)], self._rows())
