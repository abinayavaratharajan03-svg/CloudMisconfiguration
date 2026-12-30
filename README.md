# CloudGuard – Cloud Misconfiguration Detection System

CloudGuard is a cloud security monitoring application designed to identify potential security misconfigurations in AWS S3 buckets and IAM configurations.

It provides a FastAPI backend, a React-based dashboard, risk assessment, and scan history management. Local AWS service simulations using Moto allow developers to test the scanning functionality without requiring a real AWS account.

## Features

### 1. Amazon S3 Security Scanner
- Checks S3 Public Access Block configuration.
- Checks server-side encryption configuration.
- Checks bucket versioning.
- Handles access-denied and unexpected errors.
- Reports potential exposure-control gaps without assuming that a bucket is publicly accessible.

### 2. AWS IAM Security Scanner
- Checks IAM user MFA configuration.
- Identifies active access keys.
- Detects old and unused active access keys.
- Supports pagination for IAM users and access keys.
- Avoids exposing access key identifiers in API responses.

### 3. Risk Assessment Engine
- Assigns risk scores based on finding severity.
- Supports contextual risk factors:
  - Exposure
  - Impact
  - Data sensitivity
  - Likelihood
- Categorizes findings into Critical, High, Medium, Low and Unknown.
- Restricts risk scores to a maximum of 100.

### 4. Security Findings and Scan History
- Stores scan findings in SQLite.
- Tracks the source of findings (`local`, `aws`, or `unknown`).
- Retrieves previously saved findings.
- Displays severity, risk scores and resource information.

### 5. Security Dashboard
- Overview dashboard with backend connection status.
- S3 and IAM scanning pages.
- Security findings table.
- Scan history page.
- Responsive interface for desktop and mobile screens.

### 6. Local AWS Simulation
- Uses Moto to simulate AWS S3 and IAM services.
- Creates temporary simulated resources for demo scans.
- Does not require a real AWS account or paid AWS access.
- Allows safe local testing of scanning functionality.

## Technology Stack

| Category | Technologies |
|---|---|
| Backend | Python 3.12, FastAPI |
| Cloud SDK | Boto3 |
| AWS Services | Amazon S3, AWS IAM |
| Local AWS Simulation | Moto |
| Database | SQLite, SQLAlchemy |
| Frontend | React, TypeScript, Vite |
| HTTP Client | Axios |
| Charts | Recharts |
| Icons | Lucide React |
| Testing | Pytest, HTTPX |
| API Documentation | Swagger UI |

## Project Structure

```text
CloudMisconfiguration/
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   │   ├── scan.py
│   │   │   └── local_scan.py
│   │   ├── core/
│   │   ├── db/
│   │   ├── models/
│   │   ├── rules/
│   │   ├── scanners/
│   │   ├── schemas/
│   │   ├── services/
│   │   └── main.py
│   │
│   └── tests/
│
├── frontend/
│   ├── src/
│   ├── public/
│   ├── package.json
│   └── index.html
│
├── src/
├── venv/
├── cloud_misconfiguration.db
├── cloud_misconfiguration_backup.db
├── requirements.txt
└── README.md
```

## Installation and Setup

### Prerequisites

- Python 3.12 or later
- Node.js and npm
- Visual Studio Code (recommended)

### 1. Clone the repository

```bash
git clone <your-repository-url>
cd CloudMisconfiguration
```

### 2. Set up the Python environment

Create a virtual environment:

```powershell
python -m venv venv
```

Activate it using Windows PowerShell:

```powershell
.\venv\Scripts\Activate.ps1
```

Install Python dependencies:

```powershell
pip install -r requirements.txt
```

### 3. Set up the frontend

Open another terminal:

```powershell
cd frontend
npm install
```

## Running the Application

The backend and frontend must run in separate terminals.

### 1. Start the backend

From the project root:

```powershell
uvicorn backend.app.main:app --reload
```

Backend URL:

http://127.0.0.1:8000

API documentation:

http://127.0.0.1:8000/docs

Health endpoint:

http://127.0.0.1:8000/health

### 2. Start the frontend

In another terminal:

```powershell
cd frontend
npm run dev
```

Frontend URL:

http://localhost:5173

## API Endpoints

### Local Demo Endpoints – Moto

These endpoints simulate AWS services locally and do not require real AWS credentials.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/local-scan/s3` | Run simulated S3 security scan |
| POST | `/api/local-scan/iam` | Run simulated IAM security scan |

### AWS Scan Endpoints

These endpoints use Boto3 clients to communicate with AWS. They require valid AWS credentials and appropriate permissions.

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/scan/s3/{bucket_name}` | Scan an AWS S3 bucket |
| POST | `/api/scan/iam` | Scan AWS IAM configurations |

### Scan History

| Method | Endpoint | Description |
|---|---|---|
| GET | `/api/scan/history` | Retrieve saved scan findings |

**Important:** Use the local Moto endpoints for development and demonstration. Do not invoke the AWS scan endpoints unless you have intentionally configured an AWS account and authorized credentials.

## Running Tests

From the project root, activate the virtual environment and run:

```powershell
python -m pytest backend/tests -v
```

The backend test suite uses Pytest and Moto to verify scanning logic, API endpoints, database operations, validation and risk assessment without requiring a live AWS account.

Latest verified test result:

**42 passed, 0 failed.**

## Security Considerations

- Local demo scanning uses Moto rather than real AWS resources.
- AWS access key identifiers are excluded or redacted in API responses.
- Do not hardcode AWS access keys or secret keys.
- Use appropriately restricted read-only IAM permissions when connecting a real AWS account.
- The application reports potential misconfigurations; it does not automatically modify AWS resources.
- A missing security configuration does not always prove that a resource is publicly exposed.
- Historical findings with an unverified source are marked `unknown`.

## Project Status

| Component | Status |
|---|---|
| FastAPI Backend | Completed |
| S3 Security Scanner | Completed |
| IAM Security Scanner | Completed |
| Risk Assessment Engine | Completed |
| SQLite Database Integration | Completed |
| Local Moto Scanning | Completed |
| React Dashboard | Completed |
| Scan History | Completed |
| Automated Backend Tests | 42 Passed |
| Final Documentation | In Progress |

## License

This project is licensed under the MIT License.
See the [LICENSE](LICENSE) file for details.