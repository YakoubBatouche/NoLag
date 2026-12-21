# NoLag deterministic network simulator

This simulator is a local, deterministic model for testing routing and redundancy logic. It does not open sockets, install drivers or modify operating-system routes.

## Run the acceptance scenarios

```bash
python -m unittest discover -s tools -t . -v
```

## Run a custom multipath case

```bash
python tools/netsim/netsim.py \
  --path fiber:38:3:5 \
  --path mobile:58:5:5 \
  --packets 50000 --seed 17
```

Each path definition is a colon-separated name, latency, jitter and loss tuple. The simulator also exposes burst loss, reordering and path-failure parameters through its Python API. Results are synthetic and must not be displayed as real player measurements.
