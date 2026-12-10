import { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { UploadCloud, Code2 } from 'lucide-react';
import api from '../services/api';

export default function UploadScan() {
  const navigate = useNavigate();
  const [mode, setMode] = useState('file');
  const [file, setFile] = useState(null);
  const [filename, setFilename] = useState('SampleVault.sol');
  const [sourceCode, setSourceCode] = useState('');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleFileSubmit = async (e) => {
    e.preventDefault();
    if (!file) return setError('Please select a .sol file first.');
    setError('');
    setLoading(true);
    try {
      const formData = new FormData();
      formData.append('file', file);
      const { data } = await api.post('/api/scans/upload', formData);
      navigate(`/scans/${data.id}`);
    } catch (err) {
      setError(err.response?.data?.detail || 'Upload failed.');
    } finally {
      setLoading(false);
    }
  };

  const handlePasteSubmit = async (e) => {
    e.preventDefault();
    if (!sourceCode.trim()) return setError('Please paste Solidity code.');
    setError('');
    setLoading(true);
    try {
      const { data } = await api.post('/api/scans/paste', { filename, source_code: sourceCode });
      navigate(`/scans/${data.id}`);
    } catch (err) {
      setError(err.response?.data?.detail || 'Analysis failed.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="max-w-3xl space-y-6">
      <div>
        <h2 className="text-2xl font-bold">New Hybrid Security Scan</h2>
        <p className="text-sm text-slate-400">Runs Slither static analysis + Vulnora AI root-cause & remediation engine.</p>
      </div>

      <div className="flex gap-2">
        <button onClick={() => setMode('file')} className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border ${mode === 'file' ? 'bg-brand-500 border-brand-500 text-white' : 'bg-slate-900 border-slate-800 text-slate-300'}`}>
          <UploadCloud className="w-4 h-4" /> Upload .sol File
        </button>
        <button onClick={() => setMode('paste')} className={`flex items-center gap-2 px-4 py-2 rounded-lg text-sm font-medium border ${mode === 'paste' ? 'bg-brand-500 border-brand-500 text-white' : 'bg-slate-900 border-slate-800 text-slate-300'}`}>
          <Code2 className="w-4 h-4" /> Paste Code
        </button>
      </div>

      {error && <div className="p-3 rounded-lg bg-red-500/15 border border-red-500/30 text-red-400 text-sm">{error}</div>}

      {mode === 'file' ? (
        <form onSubmit={handleFileSubmit} className="p-6 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
          <label className="flex flex-col items-center justify-center border-2 border-dashed border-slate-700 hover:border-brand-500 rounded-xl p-10 cursor-pointer transition">
            <UploadCloud className="w-10 h-10 text-brand-500 mb-3" />
            <span className="text-sm font-medium">{file ? file.name : 'Click to choose a Solidity (.sol) file'}</span>
            <span className="text-xs text-slate-400 mt-1">Maximum file size: 500 KB</span>
            <input type="file" accept=".sol" className="hidden" onChange={(e) => setFile(e.target.files?.[0] || null)} />
          </label>
          <button type="submit" disabled={loading} className="w-full py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 font-medium text-white transition disabled:opacity-50">
            {loading ? 'Analyzing with Slither + AI...' : 'Run Hybrid Security Scan'}
          </button>
        </form>
      ) : (
        <form onSubmit={handlePasteSubmit} className="p-6 rounded-xl bg-slate-900 border border-slate-800 space-y-4">
          <div>
            <label className="block text-sm text-slate-300 mb-1">Filename</label>
            <input type="text" value={filename} onChange={(e) => setFilename(e.target.value)} className="w-full px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm" />
          </div>
          <div>
            <label className="block text-sm text-slate-300 mb-1">Solidity Source Code</label>
            <textarea rows={12} value={sourceCode} onChange={(e) => setSourceCode(e.target.value)} placeholder="// SPDX-License-Identifier: MIT&#10;pragma solidity ^0.8.20;" className="w-full p-3.5 rounded-lg bg-slate-950 border border-slate-700 font-mono text-xs focus:border-brand-500 focus:outline-none" />
          </div>
          <button type="submit" disabled={loading} className="w-full py-2.5 rounded-lg bg-brand-500 hover:bg-brand-600 font-medium text-white transition disabled:opacity-50">
            {loading ? 'Analyzing with Slither + AI...' : 'Run Hybrid Security Scan'}
          </button>
        </form>
      )}
    </div>
  );
}
