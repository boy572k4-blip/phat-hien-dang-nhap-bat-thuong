import { CartesianGrid, Cell, ReferenceArea, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";

import { ACTION_COLORS, ACTION_LABELS, actionLabel } from "../services/risk";

// Biểu đồ điểm rủi ro: MỖI LẦN THỬ LÀ MỘT CHẤM, tô màu theo hành động hệ thống đã quyết định, nền tô 3 vùng ngưỡng
// (cảnh báo / xác thực thêm / khoá). Trước đây biểu đồ nối điểm của 100 lần thử gần nhất của mọi tài khoản thành một
// đường liền — đường đó không mang nghĩa gì và trục thời gian không đều. Dữ liệu từ GET /dashboard/overview (dùng chung
// cửa sổ thời gian với thẻ số và bản đồ).
const BAND_AREAS = [
  { from: "alert_at", to: "step_up_at", label: "cảnh báo", color: ACTION_COLORS.alert },
  { from: "step_up_at", to: "lock_at", label: "xác thực thêm", color: ACTION_COLORS.step_up },
  { from: "lock_at", to: null, label: "khoá", color: ACTION_COLORS.lock },
];

function formatTick(ms, windowMinutes) {
  const d = new Date(ms);
  const time = d.toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" });
  if (windowMinutes <= 1440) return time;
  return `${d.getDate()}/${d.getMonth() + 1} ${time}`;
}

function PointTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const p = payload[0].payload;
  return (
    <div className="risk-chart__tooltip">
      <strong>{p.username}</strong> — {p.success ? "đúng mật khẩu" : "sai mật khẩu"}
      <br />
      Điểm <strong>{p.score}</strong> → <span style={{ color: ACTION_COLORS[p.action] }}>{actionLabel(p.action)}</span>
      <br />
      {p.ip_address}
      {p.city ? ` · ${p.city}` : ""}
      {p.country ? `, ${p.country}` : ""}
      <br />
      {new Date(p.t).toLocaleString("vi-VN")}
    </div>
  );
}

export default function RiskChartPanel({ overview, error, windowLabel }) {
  const scored = overview
    ? overview.points.filter((p) => p.score !== null && p.action !== null).map((p) => ({ ...p, t: Date.parse(p.created_at) }))
    : [];
  // MỘT loạt chấm, tô màu từng chấm: với nhiều loạt (mỗi hành động một loạt), chú thích của Recharts lấy nhầm chấm của
  // loạt khác cùng chỉ số (rê vào chấm đỏ lại hiện một lần thử "cảnh báo").
  const counts = Object.keys(ACTION_LABELS).map((action) => ({ action, n: scored.filter((p) => p.action === action).length }));
  const bands = overview?.action_bands;
  const domain = overview ? [Date.parse(overview.since), Date.parse(overview.now)] : [0, 1];
  // Mốc chia đều cả khoảng thời gian — để Recharts tự chọn thì nó lấy mốc theo dữ liệu (một cụm chấm = một nhãn).
  const ticks = Array.from({ length: 7 }, (_, i) => domain[0] + ((domain[1] - domain[0]) * i) / 6);

  return (
    <section className="dashboard-panel risk-chart" aria-label="Biểu đồ điểm rủi ro">
      <h2>Điểm rủi ro từng lần thử</h2>
      <div className="dashboard-panel__body">
        {error && !overview && <p className="dashboard-panel__placeholder">{error}</p>}
        {!error && !overview && (
          <p className="dashboard-panel__placeholder">
            <span className="spinner" />
            Đang tải...
          </p>
        )}
        {overview && (
          <div className="risk-chart__wrap">
            <div className="risk-chart__legend">
              {counts.map(({ action, n }) => (
                <span key={action}>
                  <i style={{ background: ACTION_COLORS[action] }} />
                  {ACTION_LABELS[action]} ({n})
                </span>
              ))}
            </div>
            <div className="risk-chart__plot">
              <ResponsiveContainer width="100%" height="100%">
                <ScatterChart margin={{ top: 8, right: 16, bottom: 4, left: -16 }}>
                  <CartesianGrid strokeDasharray="3 3" />
                  {bands &&
                    BAND_AREAS.map(({ from, to, label, color }) => (
                      <ReferenceArea
                        key={from}
                        y1={bands[from]}
                        y2={to ? bands[to] : 100}
                        fill={color}
                        fillOpacity={0.08}
                        stroke="none"
                        label={{ value: `${label} ≥ ${bands[from]}`, position: "insideTopLeft", fontSize: 10, fill: color }}
                      />
                    ))}
                  <XAxis
                    type="number"
                    dataKey="t"
                    domain={domain}
                    scale="time"
                    ticks={ticks}
                    interval={0}
                    tickFormatter={(ms) => formatTick(ms, overview.window_minutes)}
                    tick={{ fontSize: 10 }}
                  />
                  <YAxis type="number" dataKey="score" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} tick={{ fontSize: 10 }} />
                  <ZAxis range={[46, 46]} />
                  <Tooltip content={<PointTooltip />} cursor={{ strokeDasharray: "3 3" }} isAnimationActive={false} />
                  <Scatter data={scored} fillOpacity={0.85} stroke="#ffffff" strokeWidth={1} isAnimationActive={false}>
                    {scored.map((p) => (
                      <Cell key={p.id} fill={ACTION_COLORS[p.action]} />
                    ))}
                  </Scatter>
                </ScatterChart>
              </ResponsiveContainer>
              {scored.length === 0 && (
                <p className="risk-chart__empty">
                  Chưa có lần thử nào được chấm điểm trong {windowLabel} qua
                  {overview.totals.unscored > 0 ? ` (${overview.totals.unscored} lần là lịch sử nạp sẵn, không có điểm)` : ""}.
                </p>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
