import React from 'react';
import type { TrafficPoint } from '../types';
import { formatRate } from '../api';

interface Props {
  history: TrafficPoint[];
  txBps: number;
  rxBps: number;
}

export const TrafficSparkline: React.FC<Props> = ({ history, txBps, rxBps }) => {
  const width = 320;
  const height = 42;
  const points = history.length > 1 ? history : [{ ts: 0, tx_rate: 0, rx_rate: 0, active: 0 }, { ts: 1, tx_rate: 0, rx_rate: 0, active: 0 }];

  const maxVal = Math.max(
    1024,
    ...points.map((p) => Math.max(p.tx_rate, p.rx_rate))
  );

  const buildPath = (key: 'tx_rate' | 'rx_rate') => {
    const stepX = width / (points.length - 1);
    return points
      .map((p, i) => {
        const x = (i * stepX).toFixed(1);
        const y = (height - 3 - (p[key] / maxVal) * (height - 7)).toFixed(1);
        return `${i === 0 ? 'M' : 'L'}${x},${y}`;
      })
      .join(' ');
  };

  const rxLine = buildPath('rx_rate');
  const txLine = buildPath('tx_rate');
  const rxArea = `${rxLine} L${width},${height} L0,${height} Z`;

  return (
    <div className="telemetry-cell spark-cell">
      <div className="spark-header">
        <span>实时吞吐（60s）</span>
        <div className="spark-legend mono">
          <span className="speed-up">↑ {formatRate(txBps)}</span>
          <span className="speed-down">↓ {formatRate(rxBps)}</span>
        </div>
      </div>
      <svg
        viewBox={`0 0 ${width} ${height}`}
        preserveAspectRatio="none"
        style={{ width: '100%', height: 40, display: 'block' }}
        aria-label="实时网络流量图"
      >
        <defs>
          <linearGradient id="rxFill" x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="#0d9468" stopOpacity="0.18" />
            <stop offset="100%" stopColor="#0d9468" stopOpacity="0.01" />
          </linearGradient>
        </defs>
        <line x1="0" y1={height - 1} x2={width} y2={height - 1} stroke="#e2e8f0" strokeWidth="1" />
        <path d={rxArea} fill="url(#rxFill)" />
        <path d={rxLine} fill="none" stroke="#0d9468" strokeWidth="1.6" strokeLinejoin="round" />
        <path d={txLine} fill="none" stroke="#1d5eff" strokeWidth="1.4" strokeLinejoin="round" strokeDasharray="3 2" />
      </svg>
    </div>
  );
};
