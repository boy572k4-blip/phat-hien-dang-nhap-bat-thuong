import "leaflet/dist/leaflet.css";
import "./DashboardPage.css";

import { useCallback, useEffect, useState } from "react";

import AdminLoginPanel from "../components/AdminLoginPanel";
import AlertListPanel from "../components/AlertListPanel";
import BlocklistPanel from "../components/BlocklistPanel";
import LogTablePanel from "../components/LogTablePanel";
import MapPanel from "../components/MapPanel";
import OverviewCards from "../components/OverviewCards";
import RiskChartPanel from "../components/RiskChartPanel";
import { apiClient } from "../services/api";
import { alertTitle } from "../services/risk";
import { useAlertsSocket } from "../services/useAlertsSocket";

const TOAST_DURATION_MS = 6000;
// WebSocket chỉ đẩy CẢNH BÁO; lần thử "cho qua" không có cảnh báo nên thẻ số / biểu đồ / bản đồ tự làm mới định kỳ.
const OVERVIEW_POLL_MS = 5000;
const WINDOWS = [
  { minutes: 15, label: "15 phút" },
  { minutes: 60, label: "1 giờ" },
  { minutes: 1440, label: "24 giờ" },
  { minutes: 10080, label: "7 ngày" },
];

// Dashboard admin — hàng thẻ số + 4 khu vực (nhiệm vụ 3.4), nối dữ liệu thật (nhiệm vụ 4.3) và cập nhật real-time qua
// WebSocket (nhiệm vụ 5.3): khi có cảnh báo mới, bảng log/biểu đồ tự làm mới + hiện popup, bản đồ vẽ đường bay nếu sự
// cố có bằng chứng di chuyển bất khả thi. Thẻ số, biểu đồ và bản đồ đọc CHUNG một lần gọi GET /dashboard/overview
// (cùng khoảng thời gian đang chọn) nên ba khu vực luôn khớp nhau.
export default function DashboardPage() {
  const [refreshKey, setRefreshKey] = useState(0);
  const [latestAlert, setLatestAlert] = useState(null);
  const [toast, setToast] = useState(null);
  const [windowMinutes, setWindowMinutes] = useState(60);
  const [overview, setOverview] = useState(null);
  const [overviewError, setOverviewError] = useState(null);

  const handleAlert = useCallback((alert) => {
    setLatestAlert(alert);
    setRefreshKey((key) => key + 1);
    setToast(alert);
  }, []);

  const connected = useAlertsSocket(handleAlert);

  useEffect(() => {
    if (!toast) return undefined;
    const timer = setTimeout(() => setToast(null), TOAST_DURATION_MS);
    return () => clearTimeout(timer);
  }, [toast]);

  useEffect(() => {
    let cancelled = false;
    const load = () =>
      apiClient
        .get("/dashboard/overview", { params: { minutes: windowMinutes } })
        .then((res) => {
          if (cancelled) return;
          setOverview(res.data);
          setOverviewError(null);
        })
        .catch(() => {
          if (!cancelled) setOverviewError("Không tải được số liệu tổng quan.");
        });
    load();
    const timer = setInterval(load, OVERVIEW_POLL_MS);
    return () => {
      cancelled = true;
      clearInterval(timer);
    };
  }, [windowMinutes, refreshKey]);

  const windowLabel = WINDOWS.find((w) => w.minutes === windowMinutes)?.label ?? `${windowMinutes} phút`;

  function changeWindow(minutes) {
    setOverview(null); // không vẽ số của khoảng cũ dưới nhãn khoảng mới
    setWindowMinutes(minutes);
  }

  return (
    <main>
      <div className="dashboard-page__header">
        <h1>📊 Dashboard giám sát</h1>
        <div className="dashboard-page__controls">
          <label className="dashboard-page__window">
            Khoảng thời gian
            <select value={windowMinutes} onChange={(e) => changeWindow(Number(e.target.value))}>
              {WINDOWS.map((w) => (
                <option key={w.minutes} value={w.minutes}>
                  {w.label} gần nhất
                </option>
              ))}
            </select>
          </label>
          <span className={connected ? "ws-status ws-status--connected" : "ws-status ws-status--disconnected"}>
            <span className="ws-status__dot" />
            {connected ? "Real-time" : "Mất kết nối, đang thử lại..."}
          </span>
        </div>
      </div>

      {toast && (
        <div className="alert-toast" role="alert">
          🚨 <strong>{alertTitle(toast)}</strong> — {toast.message}
        </div>
      )}

      <OverviewCards overview={overview} windowLabel={windowLabel} />

      <div className="dashboard-grid">
        <RiskChartPanel overview={overview} error={overviewError} windowLabel={windowLabel} />
        <MapPanel latestAlert={latestAlert} points={overview?.points ?? null} windowLabel={windowLabel} />
        <LogTablePanel refreshKey={refreshKey} />
        <AlertListPanel latestAlert={latestAlert} />
      </div>

      <BlocklistPanel externalKey={`${refreshKey}:${overview?.active_blocks.total ?? ""}`} />
      <AdminLoginPanel />
    </main>
  );
}
