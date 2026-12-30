# PAWL

Adaptive authenticated encryption for medical sensor nodes, with a security floor checked by the gateway.

This repository contains the code and the processed results of the article *PAWL: Energy-Aware Adaptive Authenticated Encryption with a Receiver-Enforced Security Floor for Medical Sensor Nodes*.

## Content

| Folder | Content |
|---|---|
| `firmware/modules/acm` | the mechanism in C: floor, decision, frames, keys, context, battery |
| `firmware/apps` | patient nodes, roots and benchmarks for the IoT-LAB M3 node |
| `gateway` | the receiver in Python |
| `formal` | ProVerif and Tamarin models, with their broken variants |
| `tests/host` | tests that run on a PC |
| `datasets` | scripts that download and prepare the PhysioNet records |
| `data` | processed results of the experiments and data of Figures 3 to 9 |

## Run on a PC

Linux, gcc and Python 3.12.

```
pip install -r requirements.txt
bash get_dependencies.sh
export PY=python3
bash gateway/build_ascon_lib.sh
bash tests/host/run_acm_decide_tests.sh
bash tests/host/run_node_tests.sh
bash tests/host/run_attack_injection.sh
```

The other tests in `tests/host` run in the same way.

The formal models need ProVerif 2.05 and Tamarin 1.12.0:

```
python3 formal/run_formal.py
python3 formal/tamarin/run_tamarin.py
```

## Build for the testbed

The firmware uses Contiki-NG 4.4 in the [IoT-LAB version](https://github.com/iot-lab/iot-lab-contiki-ng), commit `cb187ce`, placed in `firmware/iot-lab-contiki-ng`. Each application has its own `Makefile`.

## Data

The medical records are not included. They are available on PhysioNet: [BIDMC](https://doi.org/10.13026/C2208R) and [MIT-BIH](https://doi.org/10.13026/C2F305). The raw testbed logs are too large for this repository.

The replay attacks were run on frames captured on the testbed (`tests/host/replay_all.py`, results in `data/replay_attacks.csv`).

The injection attacks were run on a PC with the node code and the gateway code, not over the air. `data/attack_injection.csv` uses the BIDMC record 08; without this record, the script runs with a synthetic signal and gives slightly different energies.

The keys in the code are test values.

## License

MIT. Contiki-NG, Ascon and Mbed TLS keep their own licenses.
