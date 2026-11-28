import "./UserRiskChart.css";

import { CartesianGrid, Cell, ReferenceArea, ResponsiveContainer, Scatter, ScatterChart, Tooltip, XAxis, YAxis, ZAxis } from "recharts";

import { ACTION_COLORS, ACTION_LABELS, actionLabel, NO_SCORE_COLOR } from "../services/risk";

// Điểm rủi ro các lần đăng nhập gần đây của MỘT tài khoản. Trục ngang là thứ tự lần đăng nhập (cũ bên trái, mới bên phải)
// để lịch sử nhiều ngày và các lần thử dồn trong vài phút đều đọc được. Lần không có điểm (lịch sử nạp sẵn) nằm ở đáy.
const BAND_AREAS = [
  { from: "alert_at", to: "step_up_at", label: "cảnh báo", color: ACTION_COLORS.alert },
  { from: "step_up_at", to: "lock_at", label: "xác thực thêm", color: ACTION_COLORS.step_up },
  { from: "lock_at", to: null, label: "khoá", color: ACTION_COLORS.lock },
];

function ChartTooltip({ active, payload }) {
  if (!active || !payload?.length) return null;
  const p = payload[0].payload;
  return (
    <div className="user-risk-chart__tooltip">
      {new Date(p.t).toLocaleString("vi-VN")}, {p.success ? "đúng mật khẩu" : "sai mật khẩu"}
      <br />
      {p.scored ? (
        <>
          Điểm <strong>{p.score}</strong> → <span style={{ color: ACTION_COLORS[p.action] }}>{actionLabel(p.action)}</span>
        </>
      ) : (
        "Lịch sử nạp sẵn, không chấm điểm"
      )}
      <br />
      {[p.city, p.country].filter(Boolean).join(", ") || p.ip_address}
      {p.device_type ? ` · ${p.device_type}` : ""}
    </div>
  );
}

export default function UserRiskChart({ timeline, bands, personal }) {
  const points = [...timeline].reverse().map((e, i) => {
    const scored = e.hybrid_risk_score !== null && e.hybrid_action !== null;
    return { ...e, i, t: Date.parse(e.created_at), scored, score: scored ? e.hybrid_risk_score : 0, action: e.hybrid_action };
  });
  const scoredCount = (action) => points.filter((p) => p.scored && p.action === action).length;
  const history = points.filter((p) => !p.scored).length;
  const sameDay = points.length > 0 && new Date(points[0].t).toDateString() === new Date(points[points.length - 1].t).toDateString();
  const ticks = points.length <= 6 ? points.map((p) => p.i) : Array.from({ length: 6 }, (_, k) => Math.round((k * (points.length - 1)) / 5));
  const tickLabel = (i) => {
    const d = new Date(points[i]?.t);
    return sameDay ? d.toLocaleTimeString("vi-VN", { hour: "2-digit", minute: "2-digit" }) : `${d.getDate()}/${d.getMonth() + 1}`;
  };

  if (points.length === 0) return <p className="user-risk-chart__empty">Chưa có lần đăng nhập nào.</p>;

  return (
    <div className="user-risk-chart">
      <div className="user-risk-chart__legend">
        {Object.entries(ACTION_LABELS).map(([action, label]) => (
          <span key={action}>
            <i style={{ background: ACTION_COLORS[action] }} />
            {label} ({scoredCount(action)})
          </span>
        ))}
        {history > 0 && (
          <span>
            <i style={{ background: NO_SCORE_COLOR }} />
            Lịch sử nạp sẵn, không chấm điểm ({history})
          </span>
        )}
        {personal && <span className="user-risk-chart__personal">Vùng màu theo ngưỡng riêng của tài khoản này</span>}
      </div>
      <div className="user-risk-chart__plot">
        <ResponsiveContainer width="100%" height="100%">
          <ScatterChart margin={{ top: 8, right: 16, bottom: 4, left: -16 }}>
            <CartesianGrid strokeDasharray="3 3" />
            {BAND_AREAS.map(({ from, to, label, color }) => (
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
              dataKey="i"
              domain={[-0.5, points.length - 0.5]}
              ticks={ticks}
              interval={0}
              tickFormatter={tickLabel}
              tick={{ fontSize: 10 }}
            />
            <YAxis type="number" dataKey="score" domain={[0, 100]} ticks={[0, 25, 50, 75, 100]} tick={{ fontSize: 10 }} />
            <ZAxis range={[46, 46]} />
            <Tooltip content={<ChartTooltip />} cursor={{ strokeDasharray: "3 3" }} isAnimationActive={false} />
            <Scatter data={points} fillOpacity={0.85} stroke="#ffffff" strokeWidth={1} isAnimationActive={false}>
              {points.map((p) => (
                <Cell key={p.id} fill={p.scored ? ACTION_COLORS[p.action] : NO_SCORE_COLOR} />
              ))}
            </Scatter>
          </ScatterChart>
        </ResponsiveContainer>
      </div>
      <p className="user-risk-chart__caption">
        Mỗi chấm là một lần đăng nhập ({points.length} lần gần nhất), cũ bên trái, mới bên phải.
      </p>
    </div>
  );
}
