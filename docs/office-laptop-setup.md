# Office-laptop setup checklist

## 1. Transfer

Copy `validating-webhook-demo.zip` to the office laptop and extract it into a folder where you can run commands.

## 2. Check what is already installed

Open Terminal, PowerShell, or Command Prompt in the extracted folder and run:

```bash
python3 scripts/check_environment.py
```

On Windows, use `py scripts/check_environment.py` if `python3` is not recognized. The project itself needs only Python 3.9+. The check reports Docker, kubectl, kind, minikube, and OpenSSL separately; missing Docker or Kubernetes does not prevent the local demo.

## 3. Run the local demo

```bash
python3 -m app.server
```

In another terminal:

```bash
python3 scripts/send_sample.py valid
python3 scripts/send_sample.py invalid
python3 scripts/send_sample.py analyze
python3 -m unittest discover -s tests -v
```

Expected behavior: the valid sample is allowed, the invalid sample is rejected with reasons, and the analyzer returns a report while leaving `allowed` true.

## 4. If Docker is permitted

```bash
docker build -t validating-webhook-demo:local .
docker run --rm -p 8080:8080 validating-webhook-demo:local
```

If Docker installation is blocked by office policy, do not try to bypass it; use the Python local mode for the assignment demonstration.

## 5. If Kubernetes is permitted

Check access first:

```bash
kubectl version --client
kubectl cluster-info
```

For a cluster where the image is available:

```bash
kubectl apply -f k8s/00-namespace.yaml
kubectl apply -f k8s/10-deployment.yaml -f k8s/20-service.yaml
kubectl -n webhook-demo port-forward svc/validating-webhook 8080:8080
```

Do not apply `30-validating-webhook-configuration.yaml` in a shared or production cluster until TLS and the CA bundle are configured. The included registration is for demonstrating the object shape; Kubernetes admission webhooks normally use HTTPS.

## What to record for the assignment

- Python version and the output of the environment check.
- Whether Docker is installed and whether `docker build` is allowed.
- Whether `kubectl cluster-info` succeeds.
- A screenshot or copied response for valid, invalid, and analyzer requests.
