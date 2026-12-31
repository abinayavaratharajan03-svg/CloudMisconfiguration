import axios from "axios";

// Backend API base URL
const API_BASE_URL = (
  import.meta.env.VITE_API_URL || "http://127.0.0.1:8000"
).replace(/\/$/, "");

// Axios instance
const api = axios.create({
  baseURL: API_BASE_URL,
  headers: {
    "Content-Type": "application/json",
  },
  timeout: 15000,
});

// Individual finding response
export interface Finding {
  id?: number;
  resource: string;
  service: string;
  issue: string;
  severity: string;
  status?: string | null;
  risk_score?: number | null;
  risk_level?: string | null;
  source?: string;
  created_at?: string | null;
}

// Complete scan response
export interface ScanResponse {
  message: string;
  total_findings: number;
  findings: Finding[];
}

// Backend health response
export interface HealthResponse {
  status: string;
}

// Check backend connection
export const checkBackendHealth = async (): Promise<HealthResponse> => {
  const response = await api.get<HealthResponse>("/health");
  return response.data;
};

// Get scan history
export const getScanHistory = async (): Promise<ScanResponse> => {
  const response = await api.get<ScanResponse>("/api/scan/history");
  return response.data;
};

// Safe local S3 demo scan using Moto
export const scanLocalS3 = async (): Promise<ScanResponse> => {
  const response = await api.post<ScanResponse>("/api/local-scan/s3");
  return response.data;
};

// Safe local IAM demo scan using Moto
export const scanLocalIAM = async (): Promise<ScanResponse> => {
  const response = await api.post<ScanResponse>("/api/local-scan/iam");
  return response.data;
};

// Existing live AWS S3 scan function.
// Do not call during local-only development.
export const scanS3Bucket = async (
  bucketName: string
): Promise<ScanResponse> => {
  const response = await api.post<ScanResponse>(
    `/api/scan/s3/${encodeURIComponent(bucketName)}`
  );
  return response.data;
};

// Existing live AWS IAM scan function.
// Do not call during local-only development.
export const scanIAM = async (): Promise<ScanResponse> => {
  const response = await api.post<ScanResponse>("/api/scan/iam");
  return response.data;
};

export default api;
