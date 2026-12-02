import React, { useState } from 'react';
import toast from 'react-hot-toast';
import {
  AlertTriangle,
  Globe,
  MapPin,
  Radar,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import AlertBadge from '../components/AlertBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import RiskScoreGauge from '../components/RiskScoreGauge';
import { getErrorMessage } from '../services/api';
import { lookupThreatIntelIp } from '../services/dashboard';
import type { ThreatIntelResult } from '../types';

const IPV4_REGEX =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export const ThreatIntel: React.FC = () => {
  const [ipInput, setIpInput] = useState('');
  const [result, setResult] = useState<ThreatIntelResult | null>(null);
  const [recentLookups, setRecentLookups] = useState<string[]>([]);
  const [isSearching, setIsSearching] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const performLookup = async (targetIp: string) => {
    const cleaned = targetIp.trim();
    if (!cleaned) return;

    if (!IPV4_REGEX.test(cleaned) && !cleaned.includes(':')) {
      setError('Please enter a valid IPv4 or IPv6 address.');
      return;
    }

    setError(null);
    setIsSearching(true);
    try {
      const data = await lookupThreatIntelIp(cleaned);
      setResult(data);
      setRecentLookups((prev) =>
        [cleaned, ...prev.filter((item) => item !== cleaned)].slice(0, 6)
      );
    } catch (err) {
      const msg = getErrorMessage(err, 'Threat intelligence lookup failed.');
      setError(msg);
      toast.error(msg);
    } finally {
      setIsSearching(false);
    }
  };

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    performLookup(ipInput);
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">Threat Intelligence</h2>
        <p className="text-sm text-gray-400">
          Inspect external IP reputation scores, ASN geolocation, and malicious threat categories
        </p>
      </div>

      {/* IP Search Card */}
      <div className="cyber-card p-6 space-y-4">
        <form onSubmit={handleSubmit} className="flex flex-col sm:flex-row gap-3">
          <div className="relative flex-1">
            <Search className="w-4 h-4 text-gray-500 absolute left-3.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={ipInput}
              onChange={(e) => setIpInput(e.target.value)}
              placeholder="Enter IPv4 or IPv6 address (e.g. 185.220.101.4)"
              className="cyber-input pl-10 font-mono"
            />
          </div>
          <button
            type="submit"
            disabled={isSearching || !ipInput.trim()}
            className="cyber-btn-primary px-6"
          >
            <Radar className="w-4 h-4" />
            {isSearching ? 'Scanning...' : 'Lookup IP'}
          </button>
        </form>

        {recentLookups.length > 0 && (
          <div className="flex flex-wrap items-center gap-2 text-xs">
            <span className="text-gray-500">Recent:</span>
            {recentLookups.map((ip) => (
              <button
                key={ip}
                onClick={() => {
                  setIpInput(ip);
                  performLookup(ip);
                }}
                className="px-2.5 py-1 rounded-md bg-gray-950 border border-gray-800 hover:border-emerald-500/40 font-mono text-cyan-300"
              >
                {ip}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* Error Banner */}
      {error && (
        <div className="cyber-card p-4 border-amber-500/40 bg-amber-500/5 flex items-center gap-3">
          <AlertTriangle className="w-5 h-5 text-amber-400 flex-shrink-0" />
          <p className="text-sm text-amber-200">{error}</p>
        </div>
      )}

      {/* Results Area */}
      {isSearching ? (
        <div className="cyber-card py-20">
          <LoadingSpinner label="Querying Global Threat Feeds..." />
        </div>
      ) : !result ? (
        <div className="cyber-card p-12 text-center border-dashed border-gray-800">
          <div className="w-14 h-14 rounded-2xl bg-cyan-500/10 border border-cyan-500/30 flex items-center justify-center mx-auto mb-4">
            <Globe className="w-7 h-7 text-cyan-400" />
          </div>
          <h3 className="text-base font-semibold text-white">
            Query an IP Address
          </h3>
          <p className="text-sm text-gray-400 mt-1 max-w-md mx-auto">
            Enter a suspicious source or destination IP above to retrieve reputation telemetry, geolocation, and threat classifications.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          {/* Reputation Gauge */}
          <div className="cyber-card p-6 flex flex-col items-center justify-center text-center">
            <RiskScoreGauge
              score={result.reputation_score}
              size="lg"
              label="Threat Score"
            />
            <div className="mt-4 flex items-center gap-2">
              {result.is_malicious ? (
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-red-500/15 text-red-400 border border-red-500/40">
                  <ShieldAlert className="w-4 h-4" />
                  Malicious Indicator
                </span>
              ) : (
                <span className="inline-flex items-center gap-1.5 px-3 py-1 rounded-full text-xs font-semibold bg-emerald-500/15 text-emerald-400 border border-emerald-500/40">
                  <ShieldCheck className="w-4 h-4" />
                  Low / Benign Reputation
                </span>
              )}
              <AlertBadge severity={result.risk_level} />
            </div>
          </div>

          {/* Geolocation & Network */}
          <div className="cyber-card p-6 space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-cyan-300">
              <MapPin className="w-4 h-4" />
              <h3>Geolocation &amp; ASN</h3>
            </div>
            <dl className="grid grid-cols-2 gap-3 text-sm">
              <div>
                <dt className="text-xs text-gray-500">IP Address</dt>
                <dd className="font-mono text-white mt-0.5">{result.ip_address}</dd>
              </div>
              <div>
                <dt className="text-xs text-gray-500">Country</dt>
                <dd className="text-gray-200 mt-0.5">
                  {result.geolocation?.country || 'Unknown'}
                  {result.geolocation?.country_code
                    ? ` (${result.geolocation.country_code})`
                    : ''}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-gray-500">City / Region</dt>
                <dd className="text-gray-200 mt-0.5">
                  {[result.geolocation?.city, result.geolocation?.region]
                    .filter(Boolean)
                    .join(', ') || '—'}
                </dd>
              </div>
              <div>
                <dt className="text-xs text-gray-500">ASN</dt>
                <dd className="font-mono text-gray-200 mt-0.5">
                  {result.geolocation?.asn || '—'}
                </dd>
              </div>
              <div className="col-span-2">
                <dt className="text-xs text-gray-500">ISP / Organization</dt>
                <dd className="text-gray-200 mt-0.5">
                  {result.geolocation?.isp || '—'}
                </dd>
              </div>
            </dl>
          </div>

          {/* Threat Categories & Exposure */}
          <div className="cyber-card p-6 space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-amber-300">
              <Server className="w-4 h-4" />
              <h3>Threat Classifications</h3>
            </div>

            <div>
              <span className="text-xs text-gray-500 block mb-2">
                Observed Threat Categories
              </span>
              {result.threat_categories && result.threat_categories.length > 0 ? (
                <div className="flex flex-wrap gap-2">
                  {result.threat_categories.map((cat) => (
                    <span
                      key={cat}
                      className="px-2.5 py-1 rounded-lg bg-red-500/10 border border-red-500/30 text-xs font-medium text-red-300"
                    >
                      {cat}
                    </span>
                  ))}
                </div>
              ) : (
                <p className="text-xs text-gray-400">
                  No malicious threat categories reported.
                </p>
              )}
            </div>

            {result.open_ports && result.open_ports.length > 0 && (
              <div>
                <span className="text-xs text-gray-500 block mb-1.5">
                  Observed Open Ports
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {result.open_ports.map((port) => (
                    <span
                      key={port}
                      className="px-2 py-0.5 rounded bg-gray-950 border border-gray-800 text-xs font-mono text-cyan-300"
                    >
                      :{port}
                    </span>
                  ))}
                </div>
              </div>
            )}

            <div className="pt-2 border-t border-gray-800 flex items-center justify-between text-xs text-gray-400">
              <span>Abuse Reports</span>
              <span className="font-mono text-white">
                {result.abuse_reports ?? 0}
              </span>
            </div>

            {result.summary && (
              <p className="text-xs text-gray-300 bg-gray-950/70 p-3 rounded-lg border border-gray-800 leading-relaxed">
                {result.summary}
              </p>
            )}
          </div>
        </div>
      )}
    </div>
  );
};

export default ThreatIntel;
