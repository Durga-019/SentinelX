import React, { useCallback, useEffect, useRef, useState } from 'react';
import { format } from 'date-fns';
import toast from 'react-hot-toast';
import {
  CheckCircle2,
  FileCode2,
  History,
  RefreshCw,
  UploadCloud,
  X,
} from 'lucide-react';
import { StatusBadge } from '../components/AlertBadge';
import LoadingSpinner from '../components/LoadingSpinner';
import { getErrorMessage } from '../services/api';
import { getUploadHistory, uploadLogs } from '../services/events';
import type { LogFormat, LogUploadResult, UploadHistoryItem } from '../types';

function detectFormatFromFile(filename: string): LogFormat {
  const lower = filename.toLowerCase();
  if (lower.endsWith('.json') || lower.endsWith('.jsonl')) return 'json';
  if (lower.endsWith('.csv')) return 'csv';
  if (lower.endsWith('.evtx') || lower.includes('windows')) return 'windows';
  return 'syslog';
}

function parsePreviewRows(content: string, logFormat: LogFormat): string[] {
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  if (logFormat === 'json') {
    try {
      const parsed = JSON.parse(content);
      if (Array.isArray(parsed)) {
        return parsed.slice(0, 8).map((item) => JSON.stringify(item));
      }
      return [JSON.stringify(parsed, null, 2)];
    } catch {
      return lines.slice(0, 8);
    }
  }
  return lines.slice(0, 8);
}

export const LogUpload: React.FC = () => {
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [logFormat, setLogFormat] = useState<LogFormat>('syslog');
  const [previewLines, setPreviewLines] = useState<string[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const [isUploading, setIsUploading] = useState(false);
  const [uploadResult, setUploadResult] = useState<LogUploadResult | null>(null);

  const [history, setHistory] = useState<UploadHistoryItem[]>([]);
  const [isLoadingHistory, setIsLoadingHistory] = useState(true);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const loadHistory = useCallback(async () => {
    setIsLoadingHistory(true);
    try {
      const items = await getUploadHistory();
      setHistory(Array.isArray(items) ? items : []);
    } catch {
      setHistory([]);
    } finally {
      setIsLoadingHistory(false);
    }
  }, []);

  useEffect(() => {
    loadHistory();
  }, [loadHistory]);

  const handleFileSelection = async (file: File) => {
    setSelectedFile(file);
    setUploadResult(null);
    const guessedFormat = detectFormatFromFile(file.name);
    setLogFormat(guessedFormat);

    try {
      const slice = file.slice(0, 32768);
      const text = await slice.text();
      setPreviewLines(parsePreviewRows(text, guessedFormat));
    } catch {
      setPreviewLines([]);
    }
  };

  const handleFormatChange = async (nextFormat: LogFormat) => {
    setLogFormat(nextFormat);
    if (selectedFile) {
      const text = await selectedFile.slice(0, 32768).text();
      setPreviewLines(parsePreviewRows(text, nextFormat));
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const file = e.dataTransfer.files?.[0];
    if (file) handleFileSelection(file);
  };

  const handleSubmit = async () => {
    if (!selectedFile) return;
    setIsUploading(true);
    try {
      const result = await uploadLogs(selectedFile, logFormat);
      setUploadResult(result);
      toast.success(
        `Ingested ${result.events_created ?? result.parsed_count} events from ${selectedFile.name}`
      );
      await loadHistory();
    } catch (err) {
      toast.error(getErrorMessage(err, 'Failed to upload log file'));
    } finally {
      setIsUploading(false);
    }
  };

  const handleClearFile = () => {
    setSelectedFile(null);
    setPreviewLines([]);
    setUploadResult(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-bold text-white">Security Log Ingestion</h2>
        <p className="text-sm text-gray-400">
          Upload Syslog, JSON, CSV, or Windows Event logs for normalization and AI threat detection
        </p>
      </div>

      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        {/* Drop Zone & Controls */}
        <div className="cyber-card p-6 xl:col-span-2 space-y-5">
          {/* Format Selector */}
          <div className="flex flex-wrap items-center justify-between gap-4">
            <span className="text-xs font-semibold uppercase tracking-wider text-gray-400">
              Select Log Format
            </span>
            <div className="flex flex-wrap gap-2">
              {(['syslog', 'json', 'csv', 'windows'] as LogFormat[]).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => handleFormatChange(fmt)}
                  className={`px-3.5 py-1.5 rounded-lg text-xs font-mono uppercase border transition-all ${
                    logFormat === fmt
                      ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50 shadow-glow-emerald'
                      : 'bg-gray-950 text-gray-400 border-gray-800 hover:text-gray-200'
                  }`}
                >
                  {fmt}
                </button>
              ))}
            </div>
          </div>

          {/* Drag & Drop Box */}
          <div
            onDragOver={(e) => {
              e.preventDefault();
              setIsDragging(true);
            }}
            onDragLeave={() => setIsDragging(false)}
            onDrop={handleDrop}
            onClick={() => fileInputRef.current?.click()}
            className={`cursor-pointer border-2 border-dashed rounded-xl p-10 text-center transition-all ${
              isDragging
                ? 'border-emerald-400 bg-emerald-500/10'
                : 'border-gray-700 hover:border-emerald-500/50 bg-gray-950/50'
            }`}
          >
            <input
              ref={fileInputRef}
              type="file"
              accept=".log,.txt,.json,.jsonl,.csv,.xml,.evtx"
              className="hidden"
              onChange={(e) => {
                const file = e.target.files?.[0];
                if (file) handleFileSelection(file);
              }}
            />
            <div className="w-12 h-12 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-center justify-center mx-auto mb-3">
              <UploadCloud className="w-6 h-6 text-emerald-400" />
            </div>
            <p className="text-sm font-medium text-white">
              {selectedFile
                ? selectedFile.name
                : 'Drop log file here or click to browse'}
            </p>
            <p className="text-xs text-gray-500 mt-1">
              Supports .log, .txt, .json, .csv, and Windows event exports
            </p>
          </div>

          {/* Selected File Preview */}
          {selectedFile && (
            <div className="space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-2 text-xs font-semibold text-cyan-300 font-mono">
                  <FileCode2 className="w-4 h-4" />
                  <span>
                    Preview ({previewLines.length} sample record(s) &bull;{' '}
                    {(selectedFile.size / 1024).toFixed(1)} KB)
                  </span>
                </div>
                <button
                  onClick={handleClearFile}
                  className="inline-flex items-center gap-1 text-xs text-gray-400 hover:text-red-400"
                >
                  <X className="w-3.5 h-3.5" />
                  Clear
                </button>
              </div>

              <div className="p-3.5 rounded-xl bg-[#050811] border border-gray-800 max-h-56 overflow-y-auto space-y-1.5">
                {previewLines.length === 0 ? (
                  <p className="text-xs text-gray-500 font-mono">
                    Binary or empty file selected — ready for server-side parsing.
                  </p>
                ) : (
                  previewLines.map((line, idx) => (
                    <div
                      key={idx}
                      className="text-xs font-mono text-gray-300 border-b border-gray-800/60 pb-1 last:border-0 break-all"
                    >
                      <span className="text-gray-600 mr-2 select-none">
                        {idx + 1}.
                      </span>
                      {line}
                    </div>
                  ))
                )}
              </div>

              <div className="flex justify-end">
                <button
                  disabled={isUploading}
                  onClick={handleSubmit}
                  className="cyber-btn-primary"
                >
                  <UploadCloud className="w-4 h-4" />
                  {isUploading ? 'Ingesting & Analyzing...' : 'Ingest Logs'}
                </button>
              </div>
            </div>
          )}

          {/* Upload Result Banner */}
          {uploadResult && (
            <div className="p-4 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-3">
                <CheckCircle2 className="w-5 h-5 text-emerald-400" />
                <div>
                  <p className="text-sm font-semibold text-emerald-200">
                    Ingestion Complete: {uploadResult.filename}
                  </p>
                  <p className="text-xs text-gray-300 font-mono">
                    Parsed {uploadResult.parsed_count}/{uploadResult.total_lines} lines
                    &bull; Created {uploadResult.events_created} events
                    {uploadResult.alerts_triggered !== undefined &&
                      ` • Triggered ${uploadResult.alerts_triggered} alerts`}
                  </p>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Upload History */}
        <div className="cyber-card p-6 space-y-4">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2">
              <History className="w-4 h-4 text-cyan-400" />
              <h3 className="text-base font-semibold text-white">
                Upload History
              </h3>
            </div>
            <button
              onClick={loadHistory}
              className="p-1.5 rounded-lg text-gray-400 hover:text-white hover:bg-gray-800"
              aria-label="Refresh upload history"
            >
              <RefreshCw className="w-3.5 h-3.5" />
            </button>
          </div>

          {isLoadingHistory ? (
            <div className="py-12">
              <LoadingSpinner size="sm" label="Loading history..." />
            </div>
          ) : history.length === 0 ? (
            <div className="py-12 text-center border border-dashed border-gray-800 rounded-xl px-4">
              <p className="text-sm text-gray-400">No uploads recorded yet</p>
              <p className="text-xs text-gray-500 mt-1">
                Ingested log batches will appear here with parsed event counts.
              </p>
            </div>
          ) : (
            <div className="space-y-3 max-h-[460px] overflow-y-auto pr-1">
              {history.map((item) => (
                <div
                  key={item.id}
                  className="p-3.5 rounded-xl bg-gray-950/70 border border-gray-800 space-y-1.5"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-semibold text-white truncate">
                      {item.filename}
                    </span>
                    <StatusBadge status={item.status} />
                  </div>
                  <div className="flex items-center justify-between text-[11px] font-mono text-gray-400">
                    <span className="uppercase text-cyan-300">{item.format}</span>
                    <span>{item.events_count} events</span>
                    <span className="text-amber-300">
                      {item.alerts_generated} alerts
                    </span>
                  </div>
                  <p className="text-[11px] text-gray-500 font-mono">
                    {(() => {
                      try {
                        return format(new Date(item.uploaded_at), 'MMM dd, HH:mm');
                      } catch {
                        return item.uploaded_at;
                      }
                    })()}
                  </p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};

export default LogUpload;
