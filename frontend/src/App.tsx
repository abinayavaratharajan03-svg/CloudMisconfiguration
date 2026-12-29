
import { useEffect, useState } from "react";
import {
  ShieldCheck,
  LayoutDashboard,
  Database,
  Users,
  FileSearch,
  History,
  Settings,
  Cloud,
  Activity,
  LockKeyhole,
  Server,
  Menu,
  X,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  Play,
  Clock,
  AlertTriangle,
} from "lucide-react";

import {
  checkBackendHealth,
  getScanHistory,
  scanLocalS3,
  scanLocalIAM,
  type Finding,
  type ScanResponse,
} from "./services/api";

import "./App.css";

type Page =
  | "Overview"
  | "S3 Scanner"
  | "IAM Scanner"
  | "Findings"
  | "Scan History";

function App() {
  const [activePage, setActivePage] = useState<Page>("Overview");

  const [backendStatus, setBackendStatus] = useState<
    "checking" | "connected" | "disconnected"
  >("checking");

  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(false);
  const [loadingHistory, setLoadingHistory] = useState(false);
  const [error, setError] = useState("");
  const [successMessage, setSuccessMessage] = useState("");
  const [lastScan, setLastScan] = useState<ScanResponse | null>(null);

  // Backend health check
  const checkConnection = async () => {
    setBackendStatus("checking");

    try {
      const result = await checkBackendHealth();

      setBackendStatus(
        result.status === "healthy" ? "connected" : "disconnected"
      );
    } catch {
      setBackendStatus("disconnected");
    }
  };

  // Retrieve saved findings from database
  const loadFindings = async () => {
    setLoadingHistory(true);
    setError("");

    try {
      const result = await getScanHistory();
      setFindings(result.findings);
    } catch {
      setError("Unable to retrieve findings. Check backend connection.");
    } finally {
      setLoadingHistory(false);
    }
  };

  // Run a safe local demo scan
  const runScan = async (service: "S3" | "IAM") => {
    setLoading(true);
    setError("");
    setSuccessMessage("");
    setLastScan(null);

    try {
      const result =
        service === "S3"
          ? await scanLocalS3()
          : await scanLocalIAM();

      setLastScan(result);
      setFindings((previous) => [
        ...result.findings,
        ...previous,
      ]);

      setSuccessMessage(
        `${service} local demo scan completed successfully. ${result.total_findings} findings detected.`
      );

      // Refresh database-backed findings
      const history = await getScanHistory();
      setFindings(history.findings);
    } catch (err: unknown) {
      if (
        typeof err === "object" &&
        err !== null &&
        "response" in err
      ) {
        const response = (
          err as {
            response?: {
              data?: {
                detail?: string;
              };
            };
          }
        ).response;

        setError(
          response?.data?.detail ||
            `${service} scan failed. Check the backend server.`
        );
      } else {
        setError(`${service} scan failed. Check the backend server.`);
      }
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    checkConnection();
    loadFindings();
  }, []);

  const navigation = [
    { name: "Overview" as Page, icon: LayoutDashboard },
    { name: "S3 Scanner" as Page, icon: Database },
    { name: "IAM Scanner" as Page, icon: Users },
    { name: "Findings" as Page, icon: FileSearch },
    { name: "Scan History" as Page, icon: History },
  ];

  // Severity style
  const severityClass = (severity: string) => {
    const value = severity.toLowerCase();

    if (value === "critical") return "severity-critical";
    if (value === "high") return "severity-high";
    if (value === "medium") return "severity-medium";
    if (value === "low") return "severity-low";

    return "severity-unknown";
  };

  // Reusable findings table
  const renderFindings = (items: Finding[]) => {
    if (loadingHistory) {
      return (
        <div className="empty-state">
          <RefreshCw size={30} />
          <p>Loading findings...</p>
        </div>
      );
    }

    if (items.length === 0) {
      return (
        <div className="empty-state">
          <ShieldCheck size={40} />
          <h3>No findings available</h3>
          <p>Run a local demo scan to detect security issues.</p>
        </div>
      );
    }

    return (
      <div className="table-wrapper">
        <table className="findings-table">
          <thead>
            <tr>
              <th>Resource</th>
              <th>Service</th>
              <th>Issue</th>
              <th>Severity</th>
              <th>Risk Score</th>
              <th>Source</th>
            </tr>
          </thead>

          <tbody>
            {items.map((finding, index) => (
              <tr key={`${finding.resource}-${finding.issue}-${index}`}>
                <td>{finding.resource}</td>
                <td>{finding.service}</td>
                <td className="issue-cell">{finding.issue}</td>
                <td>
                  <span
                    className={`severity-badge ${severityClass(
                      finding.severity
                    )}`}
                  >
                    {finding.severity}
                  </span>
                </td>
                <td>{finding.risk_score ?? "N/A"}</td>
                <td>{finding.source ?? "Unknown"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  };

  // Scanner result display
  const renderScanResult = () => {
    if (!lastScan) return null;

    return (
      <div className="scan-result">
        <div className="scan-result-heading">
          <CheckCircle2 size={20} />
          <div>
            <strong>{lastScan.message}</strong>
            <p>{lastScan.total_findings} findings detected</p>
          </div>
        </div>

        {renderFindings(lastScan.findings)}
      </div>
    );
  };

  const renderPage = () => {
    switch (activePage) {
      case "S3 Scanner":
        return (
          <section className="content-panel">
            <div className="panel-heading">
              <Database size={22} />
              <div>
                <h2>Amazon S3 Scanner</h2>
                <p>Review S3 bucket security configuration.</p>
              </div>
            </div>

            <div className="notice-box">
              <AlertCircle size={20} />
              <div>
                <strong>Local Demo Mode (Moto)</strong>
                <p>
                  This scan creates a temporary simulated S3 bucket.
                  No real AWS account or credentials are used.
                </p>
              </div>
            </div>

            <p className="muted-text">
              S3 checks include public access controls, encryption
              and versioning.
            </p>

            <button
              className="scan-button"
              onClick={() => runScan("S3")}
              disabled={loading || backendStatus !== "connected"}
            >
              {loading ? (
                <RefreshCw size={17} />
              ) : (
                <Play size={17} />
              )}
              {loading ? "Scanning..." : "Run Local S3 Scan"}
            </button>

            {error && (
              <div className="error-message">
                <AlertCircle size={18} />
                {error}
              </div>
            )}

            {successMessage && (
              <div className="success-message">
                <CheckCircle2 size={18} />
                {successMessage}
              </div>
            )}

            {renderScanResult()}
          </section>
        );

      case "IAM Scanner":
        return (
          <section className="content-panel">
            <div className="panel-heading">
              <Users size={22} />
              <div>
                <h2>AWS IAM Scanner</h2>
                <p>Review identity and access security.</p>
              </div>
            </div>

            <div className="notice-box">
              <AlertCircle size={20} />
              <div>
                <strong>Local Demo Mode (Moto)</strong>
                <p>
                  This scan creates a simulated IAM user and access key.
                  No real AWS account or credentials are used.
                </p>
              </div>
            </div>

            <p className="muted-text">
              IAM checks include user MFA and access key activity.
            </p>

            <button
              className="scan-button"
              onClick={() => runScan("IAM")}
              disabled={loading || backendStatus !== "connected"}
            >
              {loading ? (
                <RefreshCw size={17} />
              ) : (
                <Play size={17} />
              )}
              {loading ? "Scanning..." : "Run Local IAM Scan"}
            </button>

            {error && (
              <div className="error-message">
                <AlertCircle size={18} />
                {error}
              </div>
            )}

            {successMessage && (
              <div className="success-message">
                <CheckCircle2 size={18} />
                {successMessage}
              </div>
            )}

            {renderScanResult()}
          </section>
        );

      case "Findings":
        return (
          <section className="content-panel">
            <div className="section-title">
              <div className="panel-heading">
                <FileSearch size={22} />
                <div>
                  <h2>Security Findings</h2>
                  <p>Review detected cloud security issues.</p>
                </div>
              </div>
            </div>

            <button
              className="refresh-button"
              onClick={loadFindings}
              disabled={loadingHistory}
            >
              <RefreshCw size={16} />
              Refresh Findings
            </button>

            {error && (
              <div className="error-message">
                <AlertCircle size={18} />
                {error}
              </div>
            )}

            {renderFindings(findings)}
          </section>
        );

      case "Scan History":
        return (
          <section className="content-panel">
            <div className="panel-heading">
              <History size={22} />
              <div>
                <h2>Scan History</h2>
                <p>Review saved scan records from the database.</p>
              </div>
            </div>

            <button
              className="refresh-button"
              onClick={loadFindings}
              disabled={loadingHistory}
            >
              <RefreshCw size={16} />
              Refresh History
            </button>

            <div className="history-summary">
              <Clock size={18} />
              Total saved findings: {findings.length}
            </div>

            {error && (
              <div className="error-message">
                <AlertCircle size={18} />
                {error}
              </div>
            )}

            {renderFindings(findings)}
          </section>
        );

      default:
        return (
          <>
            <section className="welcome-section">
              <div>
                <p className="eyebrow">SECURITY OVERVIEW</p>
                <h2>Cloud Security Dashboard</h2>
                <p>
                  Monitor AWS S3 and IAM configuration risks from one place.
                </p>
              </div>

              <div className="welcome-icon">
                <ShieldCheck size={42} />
              </div>
            </section>

            <section className="status-grid">
              <div className="status-card">
                <div className="status-card-top">
                  <span>Backend API</span>
                  <Server size={21} />
                </div>

                <div className="status-value">
                  {backendStatus === "connected"
                    ? "Connected"
                    : backendStatus === "checking"
                      ? "Checking..."
                      : "Disconnected"}
                </div>

                <div className="status-description">
                  {backendStatus === "connected" ? (
                    <span className="success-text">
                      <CheckCircle2 size={15} /> API is healthy
                    </span>
                  ) : backendStatus === "disconnected" ? (
                    <span className="danger-text">
                      <AlertCircle size={15} /> API unavailable
                    </span>
                  ) : (
                    <span className="muted-text">
                      Checking API status
                    </span>
                  )}
                </div>
              </div>

              <div className="status-card">
                <div className="status-card-top">
                  <span>Cloud Services</span>
                  <Cloud size={21} />
                </div>

                <div className="status-value">2</div>

                <div className="status-description">
                  S3 and IAM supported
                </div>
              </div>

              <div className="status-card">
                <div className="status-card-top">
                  <span>Total Findings</span>
                  <AlertTriangle size={21} />
                </div>

                <div className="status-value">{findings.length}</div>

                <div className="status-description">
                  Saved database records
                </div>
              </div>

              <div className="status-card">
                <div className="status-card-top">
                  <span>Scan Mode</span>
                  <LockKeyhole size={21} />
                </div>

                <div className="status-value">Local</div>

                <div className="status-description">
                  Moto simulation only
                </div>
              </div>
            </section>

            <section className="content-panel">
              <div className="section-title">
                <div>
                  <h2>Security Modules</h2>
                  <p>Available cloud security scanning modules</p>
                </div>
              </div>

              <div className="module-grid">
                <button
                  className="module-card"
                  onClick={() => setActivePage("S3 Scanner")}
                >
                  <div className="module-icon">
                    <Database size={25} />
                  </div>

                  <h3>Amazon S3 Security</h3>

                  <p>
                    Check bucket public access, encryption and versioning.
                  </p>

                  <span>Explore module →</span>
                </button>

                <button
                  className="module-card"
                  onClick={() => setActivePage("IAM Scanner")}
                >
                  <div className="module-icon">
                    <Users size={25} />
                  </div>

                  <h3>IAM Security</h3>

                  <p>
                    Review MFA configuration and access key activity.
                  </p>

                  <span>Explore module →</span>
                </button>
              </div>
            </section>

            <section className="content-panel backend-panel">
              <div className="backend-panel-icon">
                <Activity size={22} />
              </div>

              <div className="backend-panel-content">
                <h3>Backend Connection</h3>

                <p>
                  {backendStatus === "connected"
                    ? "FastAPI backend is responding successfully."
                    : backendStatus === "checking"
                      ? "Checking connection to the FastAPI backend."
                      : "Unable to connect. Check whether the backend server is running."}
                </p>
              </div>

              <button
                className="refresh-button"
                onClick={checkConnection}
                disabled={backendStatus === "checking"}
              >
                <RefreshCw size={16} />
                Refresh
              </button>
            </section>
          </>
        );
    }
  };

  return (
    <div className="app-layout">
      {mobileMenuOpen && (
        <button
          className="mobile-overlay"
          aria-label="Close navigation"
          onClick={() => setMobileMenuOpen(false)}
        />
      )}

      <aside className={`sidebar ${mobileMenuOpen ? "sidebar-open" : ""}`}>
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={25} />
          </div>

          <div>
            <h1>CloudGuard</h1>
            <span>SECURITY CENTER</span>
          </div>

          <button
            className="mobile-close"
            onClick={() => setMobileMenuOpen(false)}
            aria-label="Close menu"
          >
            <X size={20} />
          </button>
        </div>

        <div className="sidebar-label">MAIN MENU</div>

        <nav className="navigation">
          {navigation.map((item) => {
            const Icon = item.icon;

            return (
              <button
                key={item.name}
                className={`nav-item ${
                  activePage === item.name ? "nav-active" : ""
                }`}
                onClick={() => {
                  setActivePage(item.name);
                  setMobileMenuOpen(false);
                  setError("");
                  setSuccessMessage("");
                  setLastScan(null);
                }}
              >
                <Icon size={19} />
                <span>{item.name}</span>
              </button>
            );
          })}
        </nav>

        <div className="sidebar-bottom">
          <div className="sidebar-label">SYSTEM</div>

          <div className="system-status">
            <span
              className={`status-dot ${
                backendStatus === "connected" ? "dot-online" : ""
              }`}
            />

            <span>
              {backendStatus === "connected"
                ? "Backend Online"
                : backendStatus === "checking"
                  ? "Checking Backend"
                  : "Backend Offline"}
            </span>
          </div>

          <div className="sidebar-footer">
            <Settings size={15} />
            <span>Version 1.0.0</span>
          </div>
        </div>
      </aside>

      <main className="main-content">
        <header className="topbar">
          <button
            className="mobile-menu"
            onClick={() => setMobileMenuOpen(true)}
            aria-label="Open navigation"
          >
            <Menu size={22} />
          </button>

          <div className="breadcrumb">
            <span>CloudGuard</span>
            <span className="breadcrumb-divider">/</span>
            <strong>{activePage}</strong>
          </div>

          <div className="topbar-right">
            <span className="environment-label">
              <span className="status-dot dot-online" />
              LOCAL ENVIRONMENT
            </span>
          </div>
        </header>

        <div className="page-content">
          {renderPage()}

          <footer className="page-footer">
            CloudGuard Security Center · Version 1.0.0
          </footer>
        </div>
      </main>
    </div>
  );
}

export default App;
