//! Optional native Python bindings; all packet decoding remains in the Rust analyzer.
use crate::{
    Analyzer,
    anonymize::{AnonymizationMap, AnonymizeFileOptions, anonymize_file},
};
use pyo3::{
    exceptions::PyValueError,
    prelude::*,
    types::{PyDict, PyList},
};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{self, BufReader, Cursor},
    path::PathBuf,
};

fn error(e: io::Error) -> PyErr {
    match e.kind() {
        io::ErrorKind::InvalidData | io::ErrorKind::InvalidInput => {
            PyValueError::new_err(e.to_string())
        }
        _ => e.into(),
    }
}
fn object(py: Python<'_>, value: Value) -> PyResult<Py<PyAny>> {
    Ok(match value {
        Value::Null => py.None(),
        Value::Bool(v) => v.into_pyobject(py)?.to_owned().into_any().unbind(),
        Value::Number(v) => {
            if let Some(v) = v.as_u64() {
                v.into_pyobject(py)?.into_any().unbind()
            } else if let Some(v) = v.as_i64() {
                v.into_pyobject(py)?.into_any().unbind()
            } else {
                v.as_f64().unwrap().into_pyobject(py)?.into_any().unbind()
            }
        }
        Value::String(v) => v.into_pyobject(py)?.into_any().unbind(),
        Value::Array(values) => {
            let list = PyList::empty(py);
            for v in values {
                list.append(object(py, v)?)?;
            }
            list.into_any().unbind()
        }
        Value::Object(values) => {
            let dict = PyDict::new(py);
            for (k, v) in values {
                dict.set_item(k, object(py, v)?)?;
            }
            dict.into_any().unbind()
        }
    })
}

fn observation_object(
    py: Python<'_>,
    observation: &crate::CaptureObservation,
) -> PyResult<Py<PyAny>> {
    use crate::CaptureObservation;
    let mut value =
        serde_json::to_value(observation).map_err(|e| PyValueError::new_err(e.to_string()))?;
    let timestamp = match observation {
        CaptureObservation::BacnetIp(o) => {
            value["observation"]["is_complete_request"] = json!(o.is_complete_request());
            o.timestamp
        }
        CaptureObservation::Mstp(o) => {
            value["observation"]["frame_type_code"] = json!(o.frame_type.to_raw());
            value["observation"]["frame_type_name"] = json!(o.frame_type.name());
            if let Some(bacnet) = &o.bacnet {
                value["observation"]["bacnet"]["is_complete_request"] =
                    json!(bacnet.is_complete_request());
            }
            o.timestamp
        }
        CaptureObservation::InvalidMstp(o) => o.timestamp,
    };
    let result = object(py, value)?;
    // Set this directly so Python receives an exact integer even beyond u64 nanoseconds.
    let body = result.bind(py).get_item("observation")?;
    body.set_item("timestamp_ns", timestamp.map(|t| t.as_nanos()))?;
    Ok(result)
}

#[pyclass(name = "Analyzer", module = "ot_pcap_processor")]
struct PythonAnalyzer {
    inner: Analyzer,
    retain_events: bool,
}
impl PythonAnalyzer {
    fn read<R: io::Read + Send>(
        &mut self,
        py: Python<'_>,
        reader: R,
        callback: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        if callback.as_ref().is_some_and(|c| !c.bind(py).is_callable()) {
            return Err(pyo3::exceptions::PyTypeError::new_err(
                "on_observation must be callable",
            ));
        }
        let mut callback_error = None;
        let retain = self.retain_events;
        let result = py.detach(|| {
            self.inner
                .read_capture_impl(reader, |analyzer, observation| {
                    if !retain {
                        analyzer.acknowledge_events(analyzer.pending_events().len());
                    }
                    if let (Some(callback), Some(observation)) = (&callback, observation) {
                        let result = Python::attach(|py| {
                            callback.call1(py, (observation_object(py, &observation)?,))?;
                            Ok::<_, PyErr>(())
                        });
                        if let Err(e) = result {
                            callback_error = Some(e);
                            return Err(io::Error::other("Python callback failed"));
                        }
                    }
                    Ok(())
                })
        });
        if let Some(e) = callback_error {
            return Err(e);
        }
        result.map_err(error)
    }
}
#[pymethods]
impl PythonAnalyzer {
    #[new]
    #[pyo3(signature = (*, bacnet_ports = None, modbus_ports = None, retain_events = false))]
    fn new(
        bacnet_ports: Option<Vec<u16>>,
        modbus_ports: Option<Vec<u16>>,
        retain_events: bool,
    ) -> Self {
        Self {
            inner: Analyzer::with_ports(
                bacnet_ports.unwrap_or_else(|| vec![47808]),
                modbus_ports.unwrap_or_else(|| vec![502]),
            ),
            retain_events,
        }
    }
    #[pyo3(signature = (path, *, on_observation = None))]
    fn read_capture(
        &mut self,
        py: Python<'_>,
        path: PathBuf,
        on_observation: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        let reader = BufReader::new(File::open(path).map_err(error)?);
        self.read(py, reader, on_observation)
    }
    #[pyo3(signature = (data, *, on_observation = None))]
    fn read_capture_bytes(
        &mut self,
        py: Python<'_>,
        data: Vec<u8>,
        on_observation: Option<Py<PyAny>>,
    ) -> PyResult<()> {
        self.read(py, Cursor::new(data), on_observation)
    }
    fn summary(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        let a = &self.inner;
        object(
            py,
            json!({
                "total_packets": a.total_packets, "decoded_packets": a.decoded_packets,
                "malformed_packets": a.malformed_packets, "skipped_frames": a.skipped_frames,
                "capture_stopped_early": a.capture_stopped_early,
                "skip_reasons": a.skipped_frame_reasons.iter().map(|(reason,count)| (reason.to_string(),*count)).collect::<std::collections::BTreeMap<_,_>>(),
                "bacnet_packets": a.bacnet_packets, "modbus_messages": a.modbus_messages,
                "sources": a.sources.iter().map(|((protocol,address),s)| json!({"protocol":protocol,"address":address,"packets":s.packets,"broadcasts":s.broadcasts,"routed":s.routed,"forwarded":s.forwarded,"messages":s.messages})).collect::<Vec<_>>(),
                "devices": a.devices.values().map(|d| json!({"instance":d.instance,"vendor_id":d.vendor_id,"address":d.address,"network":d.network})).collect::<Vec<_>>(),
                "edges": a.edges.iter().map(|((protocol,source,destination),count)| json!({"protocol":protocol,"source":source,"destination":destination,"count":count})).collect::<Vec<_>>(),
                "bvlc_functions": a.bvlc_stats.iter().map(|((kind,code),stats)| json!({"bvlc_type":kind,"function":crate::BvlcFunction::lookup(*kind,*code),"stats":stats})).collect::<Vec<_>>(),
                "mstp_buses": a.mstp_buses.iter().map(|(bus,stats)| json!({"bus":bus,"stats":stats})).collect::<Vec<_>>()
            }),
        )
    }
    fn graph_dot(&self) -> String {
        self.inner.graph_dot()
    }
    fn corona_turtle(&self) -> String {
        self.inner.corona_turtle()
    }
    fn pending_events(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        object(py,Value::Array(self.inner.pending_events().iter().map(|e|json!({"protocol":e.protocol,"device_a":e.device_a,"device_b":e.device_b,"time_unix_nano":e.time_unix_nano.to_string()})).collect()))
    }
    fn acknowledge_events(&mut self, count: usize) {
        self.inner.acknowledge_events(count);
    }
}

#[pyclass(name = "AnonymizationMap", module = "ot_pcap_processor")]
struct PythonMap {
    inner: AnonymizationMap,
}
#[pymethods]
impl PythonMap {
    #[new]
    #[pyo3(signature = (*, subnets = None, ipv4_prefix = 24, ipv6_prefix = 64, device_ids = false))]
    fn new(
        subnets: Option<Vec<String>>,
        ipv4_prefix: u8,
        ipv6_prefix: u8,
        device_ids: bool,
    ) -> PyResult<Self> {
        let mut inner = AnonymizationMap {
            ipv4_prefix,
            ipv6_prefix,
            anonymize_device_ids: device_ids,
            ..Default::default()
        };
        for subnet in subnets.unwrap_or_default() {
            inner.add_subnet(&subnet).map_err(error)?;
        }
        inner.validate().map_err(error)?;
        Ok(Self { inner })
    }
    #[staticmethod]
    fn load(py: Python<'_>, path: PathBuf) -> PyResult<Self> {
        py.detach(|| AnonymizationMap::load(&path))
            .map(|inner| Self { inner })
            .map_err(error)
    }
    fn save(&self, py: Python<'_>, path: PathBuf) -> PyResult<()> {
        py.detach(|| self.inner.save(&path)).map_err(error)
    }
    fn add_subnet(&mut self, cidr: &str) -> PyResult<()> {
        self.inner.add_subnet(cidr).map_err(error)
    }
    fn map_ip(&mut self, address: &str) -> PyResult<String> {
        let ip = address
            .parse()
            .map_err(|e: std::net::AddrParseError| PyValueError::new_err(e.to_string()))?;
        self.inner
            .map_ip(ip)
            .map(|ip| ip.to_string())
            .map_err(error)
    }
    fn to_json(&self) -> PyResult<String> {
        serde_json::to_string_pretty(&self.inner).map_err(|e| PyValueError::new_err(e.to_string()))
    }
    fn to_dict(&self, py: Python<'_>) -> PyResult<Py<PyAny>> {
        object(
            py,
            serde_json::to_value(&self.inner).map_err(|e| PyValueError::new_err(e.to_string()))?,
        )
    }
    #[staticmethod]
    fn from_json(text: &str) -> PyResult<Self> {
        let inner: AnonymizationMap =
            serde_json::from_str(text).map_err(|e| PyValueError::new_err(e.to_string()))?;
        inner.validate().map_err(error)?;
        Ok(Self { inner })
    }
}

#[pyfunction]
#[pyo3(signature = (input, output, *, map_path = None, subnets = None, ipv4_prefix = None, ipv6_prefix = None, mstp_network = None, bip6_network = None, device_ids = false, ethernet_networks = None, bacnet_ports = None))]
#[allow(clippy::too_many_arguments)]
fn anonymize_capture(
    py: Python<'_>,
    input: PathBuf,
    output: PathBuf,
    map_path: Option<PathBuf>,
    subnets: Option<Vec<String>>,
    ipv4_prefix: Option<u8>,
    ipv6_prefix: Option<u8>,
    mstp_network: Option<u16>,
    bip6_network: Option<u16>,
    device_ids: bool,
    ethernet_networks: Option<Vec<u16>>,
    bacnet_ports: Option<Vec<u16>>,
) -> PyResult<Py<PyAny>> {
    let options = AnonymizeFileOptions {
        input,
        output,
        map_path,
        subnets: subnets.unwrap_or_default(),
        ipv4_prefix,
        ipv6_prefix,
        mstp_network,
        bip6_network,
        device_ids,
        ethernet_networks: ethernet_networks.unwrap_or_default(),
        bacnet_ports: bacnet_ports.unwrap_or_else(|| vec![47808]),
    };
    let (report, map_path, _) = py.detach(|| anonymize_file(options)).map_err(error)?;
    let mut result =
        serde_json::to_value(report).map_err(|e| PyValueError::new_err(e.to_string()))?;
    result["map_path"] = json!(map_path);
    object(py, result)
}

#[pyfunction]
fn run_cli(py: Python<'_>, args: Vec<String>) -> PyResult<()> {
    py.detach(|| {
        crate::cli::run_with_args(args.into_iter().map(Into::into).collect())
            .map_err(|e| e.to_string())
    })
    .map_err(pyo3::exceptions::PyRuntimeError::new_err)
}

#[pyfunction]
#[pyo3(signature = (choice, *, confirmed))]
fn service_name(choice: u8, confirmed: bool) -> String {
    let class = if confirmed {
        crate::BacnetServiceClass::Confirmed
    } else {
        crate::BacnetServiceClass::Unconfirmed
    };
    crate::BacnetService::lookup(class, choice).name
}

#[pyfunction]
fn bvlc_function_name(bvlc_type: u8, function: u8) -> String {
    crate::BvlcFunction::lookup(bvlc_type, function).name
}

#[pyfunction]
fn decode_bvlc(py: Python<'_>, data: Vec<u8>) -> PyResult<Py<PyAny>> {
    let metadata = py.detach(|| crate::BvlcObservation::decode(&data));
    object(
        py,
        serde_json::to_value(metadata).map_err(|e| PyValueError::new_err(e.to_string()))?,
    )
}

#[pymodule]
fn _native(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_function(wrap_pyfunction!(run_cli, m)?)?;
    m.add_function(wrap_pyfunction!(service_name, m)?)?;
    m.add_function(wrap_pyfunction!(bvlc_function_name, m)?)?;
    m.add_function(wrap_pyfunction!(decode_bvlc, m)?)?;
    m.add_class::<PythonAnalyzer>()?;
    m.add_class::<PythonMap>()?;
    m.add_function(wrap_pyfunction!(anonymize_capture, m)?)?;
    m.add("__version__", env!("CARGO_PKG_VERSION"))?;
    Ok(())
}
