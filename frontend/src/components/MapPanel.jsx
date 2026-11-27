import L from "leaflet";
import markerIcon2x from "leaflet/dist/images/marker-icon-2x.png";
import markerIcon from "leaflet/dist/images/marker-icon.png";
import markerShadow from "leaflet/dist/images/marker-shadow.png";
import { useEffect, useMemo, useState } from "react";
import { CircleMarker, MapContainer, Marker, Polyline, Popup, TileLayer, useMap } from "react-leaflet";

import { apiClient } from "../services/api";
import { ACTION_COLORS, ACTION_LABELS, actionColor, actionLabel, NO_SCORE_COLOR, travelLine } from "../services/risk";

// Fix icon marker mặc định của Leaflet bị vỡ khi bundler (Vite) không tự
// resolve đúng đường dẫn ảnh — lỗi rất phổ biến với react-leaflet.
delete L.Icon.Default.prototype._getIconUrl;
L.Icon.Default.mergeOptions({
  iconRetinaUrl: markerIcon2x,
  iconUrl: markerIcon,
  shadowUrl: markerShadow,
});

// Đổi khung nhìn khi `fitKey` đổi (có đường bay mới, hoặc số vị trí khác đi) — không đổi ở mỗi lần làm mới dữ liệu,
// để quản trị viên đang kéo/zoom bản đồ không bị giật về. Không có khung nhìn tự động, điểm ở xa (Mỹ/Úc) bị cắt mất
// khiến trông như bản đồ không vẽ gì (gặp thật khi test impossible_travel ở Tuần 6).
function FitView({ positions, fitKey }) {
  const map = useMap();

  useEffect(() => {
    if (!positions.length) return;
    if (positions.length === 1) map.setView(positions[0], 6);
    else map.fitBounds(positions, { padding: [30, 30], maxZoom: 6 });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- chỉ theo fitKey, xem chú thích trên
  }, [fitKey, map]);

  return null;
}

// Bản đồ: mỗi lần thử có toạ độ (tra GeoIP) là một chấm tô màu theo hành động; giữ đường đỏ của lần di chuyển bất khả
// thi gần nhất — hai đầu đọc từ bằng chứng ĐÃ LƯU của cảnh báo (MR23), cả khi nhận qua WebSocket lẫn khi tải lại trang.
export default function MapPanel({ latestAlert, points, windowLabel }) {
  const [line, setLine] = useState(null);

  useEffect(() => {
    let cancelled = false;
    apiClient
      .get("/alerts", { params: { sort: "recent", page_size: 50 } })
      .then((res) => {
        const recent = res.data.items.map(travelLine).find(Boolean);
        if (!cancelled && recent) setLine((current) => current ?? recent);
      })
      .catch(() => {}); // bản đồ vẫn dùng được khi không tải được lịch sử, chỉ chưa có đường bay cũ
    return () => {
      cancelled = true;
    };
  }, []);

  useEffect(() => {
    const latest = travelLine(latestAlert);
    if (latest) setLine(latest);
  }, [latestAlert]);

  const located = useMemo(
    () => (points ?? []).filter((p) => p.latitude !== null && p.longitude !== null),
    [points]
  );
  const positions = line ? [line.from, line.to] : located.map((p) => [p.latitude, p.longitude]);
  const fitKey = line ? `line:${line.from}:${line.to}` : `points:${located.length}`;

  return (
    <section className="dashboard-panel map-panel" aria-label="Bản đồ đăng nhập">
      <h2>Bản đồ đăng nhập</h2>
      <div className="dashboard-panel__body map-panel__body">
        <MapContainer center={[16.0, 106.0]} zoom={5} style={{ height: "100%", width: "100%" }}>
          <TileLayer
            attribution='&copy; <a href="https://www.openstreetmap.org/copyright">OpenStreetMap</a>'
            url="https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png"
          />
          {located.map((p) => (
            <CircleMarker
              key={p.id}
              center={[p.latitude, p.longitude]}
              radius={p.action === "lock" || p.action === "step_up" ? 8 : 6}
              pathOptions={{ color: "#ffffff", weight: 1, fillColor: actionColor(p.action), fillOpacity: 0.85 }}
            >
              <Popup>
                <strong>{p.username}</strong> — {p.success ? "đúng mật khẩu" : "sai mật khẩu"}
                <br />
                {[p.city, p.country].filter(Boolean).join(", ") || "không rõ vị trí"} · {p.ip_address}
                <br />
                {p.score !== null ? `Điểm ${p.score} → ${actionLabel(p.action)}` : "Lịch sử nạp sẵn (không có điểm)"}
                <br />
                {new Date(p.created_at).toLocaleString("vi-VN")}
              </Popup>
            </CircleMarker>
          ))}
          {line && (
            <>
              <Marker position={line.from} />
              <Marker position={line.to} />
              <Polyline positions={[line.from, line.to]} pathOptions={{ color: "red", weight: 3 }} />
            </>
          )}
          <FitView positions={positions} fitKey={fitKey} />
        </MapContainer>

        <div className="map-panel__legend">
          {Object.entries(ACTION_LABELS).map(([action, label]) => (
            <span key={action}>
              <i style={{ background: ACTION_COLORS[action] }} />
              {label}
            </span>
          ))}
          <span>
            <i style={{ background: NO_SCORE_COLOR }} />
            Lịch sử
          </span>
          {line && (
            <span>
              <i className="map-panel__legend-line" />
              Di chuyển bất khả thi
            </span>
          )}
        </div>

        {points && located.length === 0 && !line && (
          <p className="map-panel__empty">
            Chưa có lần đăng nhập nào có vị trí trong {windowLabel} qua. IP nội bộ (127.0.0.1, 192.168.x.x) không tra được vị
            trí — đăng nhập từ IP công khai (4G, VPN, Tor) sẽ hiện chấm ở đây.
          </p>
        )}
      </div>
    </section>
  );
}
