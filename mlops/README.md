# MLOps Setup Guide

This directory contains the configuration required to run the **MLflow tracking and model registry server** used by the Sentinel project. The MLflow server manages experiment tracking, model artifacts, and model versioning.
---

# Directory Structure

The expected directory structure for the `mlops` folder is:

```
mlops/
├── artifacts/        # MLflow model artifacts (generated at runtime)
├── mlruns/           # MLflow experiment tracking data (generated at runtime)
├── mlflow.db         # SQLite database used by MLflow registry
├── docker-compose.yml
├── start_mlflow.sh
└── README.md
```

### Description

| Item                 | Purpose                                     |
| -------------------- | ------------------------------------------- |
| `docker-compose.yml` | Defines the MLflow server container         |
| `start_mlflow.sh`    | Script used to start the MLflow server      |
| `artifacts/`         | Stores trained model artifacts              |
| `mlruns/`            | Stores experiment logs and metrics          |
| `mlflow.db`          | SQLite database for model registry metadata |

---


# Initial Setup

Create the required directories before starting the MLflow server.

```
mkdir -p mlops/artifacts
mkdir -p mlops/mlruns
touch mlops/mlflow.db
```

---

# Permission Setup

Docker needs write access to the runtime directories.

Run:

```
chmod -R 777 mlops/artifacts
chmod -R 777 mlops/mlruns
chmod 777 mlops/mlflow.db
```

These permissions allow the MLflow container to write experiment logs, artifacts, and registry metadata.

---

# Starting the MLflow Server

From the `mlops` directory run:

```
bash start_mlflow.sh
```

This will start the MLflow server inside Docker.

The server will be available at:

```
http://localhost:5000
```

---

# Verifying the Server

After starting the server:

1. Open a browser
2. Navigate to:

```
http://localhost:5000
```

You should see the MLflow UI where you can view:

* experiments
* runs
* metrics
* model registry

---

# Model Storage

When models are trained and logged using MLflow, the following structure will appear automatically:

```
mlops/artifacts/
 └ experiment_id/
    └ models/
       └ model_version/
          └ artifacts/
             ├ MLmodel
             ├ model.pkl
             └ environment files
```

These artifacts contain the serialized models used by the Sentinel backend.

---

# Notes

* The MLflow server must be running if the backend loads models using the **Model Registry URI**, for example:

```
models:/access-risk-model/Production
```

* If loading models directly from artifact paths, the MLflow server is not required.

---

# Summary

The `mlops` folder provides:

* experiment tracking
* model artifact storage
* model registry and versioning
* centralized model management

It allows the Sentinel project to demonstrate a complete **MLOps workflow** from training to deployment.
