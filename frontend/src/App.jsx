import { Routes, Route } from 'react-router-dom';
import Dashboard from './pages/Dashboard.jsx';
import Report from './pages/Report.jsx';
import Scan from './pages/Scan.jsx';

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Dashboard />} />
      <Route path="/report" element={<Report />} />
      <Route path="/scan" element={<Scan />} />
    </Routes>
  );
}
