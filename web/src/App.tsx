import { Route, Routes } from 'react-router-dom';
import { Layout } from './components/Layout';
import { AiHubPage } from './pages/AiHubPage';
import { CompliancePage } from './pages/CompliancePage';
import { DocsPage } from './pages/DocsPage';
import { FullReviewPage } from './pages/FullReviewPage';
import { HistoryPage } from './pages/HistoryPage';
import { LandingPage } from './pages/LandingPage';
import { NewScanPage } from './pages/NewScanPage';
import { ResultsPage } from './pages/ResultsPage';

export function App() {
  return (
    <Layout>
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
    </Layout>
  );
}
