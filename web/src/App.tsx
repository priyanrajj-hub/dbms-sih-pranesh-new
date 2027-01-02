import { Suspense, lazy } from 'react';
import { Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';

const LandingPage = lazy(() => import('./pages/LandingPage').then((m) => ({ default: m.LandingPage })));
const NewScanPage = lazy(() => import('./pages/NewScanPage').then((m) => ({ default: m.NewScanPage })));
const FullReviewPage = lazy(() => import('./pages/FullReviewPage').then((m) => ({ default: m.FullReviewPage })));
const ResultsPage = lazy(() => import('./pages/ResultsPage').then((m) => ({ default: m.ResultsPage })));
const HistoryPage = lazy(() => import('./pages/HistoryPage').then((m) => ({ default: m.HistoryPage })));
const CompliancePage = lazy(() => import('./pages/CompliancePage').then((m) => ({ default: m.CompliancePage })));
const AiHubPage = lazy(() => import('./pages/AiHubPage').then((m) => ({ default: m.AiHubPage })));
const DocsPage = lazy(() => import('./pages/DocsPage').then((m) => ({ default: m.DocsPage })));

export function App() {
  return (
    <Layout>
      <Suspense fallback={<div className="p-8 font-mono text-xs text-[var(--ink-muted)]">Loading view...</div>}>
        <Routes>
          <Route path="/" element={<LandingPage />} />
          <Route path="/scan" element={<NewScanPage />} />
          <Route path="/review" element={<FullReviewPage />} />
          <Route path="/scans/:id" element={<ResultsPage />} />
          <Route path="/history" element={<HistoryPage />} />
          <Route path="/compliance" element={<CompliancePage />} />
          <Route path="/ai" element={<AiHubPage />} />
          <Route path="/docs" element={<DocsPage />} />
        </Routes>
      </Suspense>
    </Layout>
  );
}
