"""Native capture analysis and persistent BACnet address anonymization."""
from ._native import Analyzer, AnonymizationMap, anonymize_capture, service_name, bvlc_function_name, decode_bvlc, __version__

__all__ = ["Analyzer", "AnonymizationMap", "analyze_capture", "anonymize_capture", "service_name", "bvlc_function_name", "decode_bvlc", "__version__"]


def analyze_capture(path, *, bacnet_ports=None, modbus_ports=None, on_observation=None):
    """Analyze a PCAP/PCAPNG file and return counters without retaining observations."""
    analyzer = Analyzer(bacnet_ports=bacnet_ports, modbus_ports=modbus_ports)
    analyzer.read_capture(path, on_observation=on_observation)
    return analyzer.summary()
