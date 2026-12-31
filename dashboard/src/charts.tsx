/** Charts without a library: one line over time and ranked bars. */
import { type KeyboardEvent, type PointerEvent, useEffect, useRef, useState } from "react";
import { short } from "./format.ts";

export interface Point {
  label: string;
  detail: string;
  value: number;
}

/** Round steps from 0 to at least `max`. */
export function scale(max: number, integers: boolean): number[] {
  if (max <= 0) return [0, 1];
  const raw = max / 4;
  const power = 10 ** Math.floor(Math.log10(raw));
  let step = ([1, 2, 2.5, 5, 10].find((s) => s * power >= raw) ?? 10) * power;
  if (integers) step = Math.max(1, Math.ceil(step));
  const ticks = [];
  for (let i = 0; i * step < max + step; i++) ticks.push(Number((i * step).toPrecision(12)));
  return ticks;
}

const HEIGHT = 200;
const LEFT = 52;
const RIGHT = 20;
const TOP = 12;
const BOTTOM = 28;

export function Trend({ points, name, format, integers }: { points: Point[]; name: string; format: (value: number) => string; integers: boolean }) {
  const box = useRef<HTMLDivElement>(null);
  const [width, setWidth] = useState(600);
  const [active, setActive] = useState<number | null>(null);
  useEffect(() => {
    if (!box.current) return;
    const observer = new ResizeObserver(([entry]) => entry && setWidth(Math.max(240, entry.contentRect.width)));
    observer.observe(box.current);
    return () => observer.disconnect();
  }, []);

  const ticks = scale(Math.max(...points.map((p) => p.value)), integers);
  const top = ticks[ticks.length - 1] ?? 1;
  const x = (i: number) => LEFT + (points.length === 1 ? 0.5 : i / (points.length - 1)) * (width - LEFT - RIGHT);
  const y = (value: number) => TOP + (1 - value / top) * (HEIGHT - TOP - BOTTOM);
  const line = points.map((p, i) => `${i ? "L" : "M"}${x(i).toFixed(1)} ${y(p.value).toFixed(1)}`).join("");
  const last = points.length - 1;
  const shown = active === null ? undefined : points[active];

  const follow = (event: PointerEvent<SVGSVGElement>) => {
    const at = event.clientX - event.currentTarget.getBoundingClientRect().left;
    const share = (at - LEFT) / Math.max(1, width - LEFT - RIGHT);
    setActive(Math.min(last, Math.max(0, Math.round(share * last))));
  };
  const step = (event: KeyboardEvent) => {
    const from = active ?? last;
    const to = { ArrowLeft: from - 1, ArrowRight: from + 1, Home: 0, End: last }[event.key];
    if (to === undefined) return;
    event.preventDefault();
    setActive(Math.min(last, Math.max(0, to)));
  };

  return (
    <div className="trend" ref={box}>
      <svg
        width={width}
        height={HEIGHT}
        role="img"
        tabIndex={0}
        aria-label={`${name} over ${points.length} analyses, now ${format(points[last]?.value ?? 0)}. Arrow keys read single values.`}
        onPointerMove={follow}
        onPointerLeave={() => setActive(null)}
        onFocus={() => setActive(last)}
        onBlur={() => setActive(null)}
        onKeyDown={step}
      >
        {ticks.map((t) => (
          <g key={t}>
            <line className={t === 0 ? "axis" : "grid"} x1={LEFT} x2={width - RIGHT} y1={y(t)} y2={y(t)} />
            <text x={LEFT - 8} y={y(t) + 4} textAnchor="end">
              {integers ? short(t) : t}
            </text>
          </g>
        ))}
        <text x={x(0)} y={HEIGHT - 8} textAnchor={points.length === 1 ? "middle" : "start"}>
          {points[0]?.label}
        </text>
        {points.length > 1 && (
          <text x={x(last)} y={HEIGHT - 8} textAnchor="end">
            {points[last]?.label}
          </text>
        )}
        {points.length > 1 && <path className="area" d={`${line}L${x(last)} ${y(0)}L${x(0)} ${y(0)}Z`} />}
        <path className="series" d={line} />
        {active !== null && <line className="cursor" x1={x(active)} x2={x(active)} y1={TOP} y2={y(0)} />}
        <circle cx={x(active ?? last)} cy={y((shown ?? points[last])?.value ?? 0)} r={5} />
      </svg>
      {shown && active !== null && (
        <div className="tooltip" role="status" style={{ left: Math.min(width - 170, Math.max(0, x(active) + 12)), top: 4 }}>
          <strong>{format(shown.value)}</strong>
          <span>{shown.detail}</span>
        </div>
      )}
    </div>
  );
}

export function Bars({ rows }: { rows: { name: string; value: number; text: string; title?: string }[] }) {
  const max = Math.max(1, ...rows.map((r) => r.value));
  return (
    <dl className="bars">
      {rows.map((row) => (
        <div key={row.name} title={row.title}>
          <dt>{row.name}</dt>
          <dd>
            <span className="track">
              <span style={{ width: `${(row.value / max) * 100}%` }} />
            </span>
            <span className="value">{row.text}</span>
          </dd>
        </div>
      ))}
    </dl>
  );
}
