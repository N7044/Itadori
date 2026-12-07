import { useEffect, useState } from 'react';
import { Navigate, Route, Routes, useNavigate } from 'react-router-dom';
import API from './api.js';
import LoginGate from './components/LoginGate.jsx';
import Dashboard from './pages/Dashboard.jsx';
import Landing from './pages/Landing.jsx';
import Report from './pages/Report.jsx';
import Scan from './pages/Scan.jsx';
import Admin from './pages/Admin.jsx';

export default function App() {
  const [ready, setReady] = useState(false);
  const [, setTick] = useState(0);
  const navigate = useNavigate();

  useEffect(() => {
    const bump = () => setTick((t) => t + 1);
    document.addEventListener('itadori:data', bump);
    API.ready.finally(() => {
      setReady(true);
      bump();
    });
    return () => document.removeEventListener('itadori:data', bump);
  }, []);

  if (!ready) {
    return (
      <div style={{ minHeight: '100vh', background: '#060309', color: '#9a93b0', display: 'grid', placeItems: 'center', fontFamily: 'JetBrains Mono, monospace', fontSize: 12 }}>
        ITADORI · probing domain…
      </div>
    );
  }

  const protect = (element) => (
    API.authRequired
      ? <LoginGate onSuccess={() => setTick((t) => t + 1)} />
      : element
  );

  return (
    <Routes>
      <Route path="/" element={API.authRequired ? <Landing /> : <Dashboard />} />
      <Route path="/welcome" element={<Landing />} />
      <Route
        path="/login"
        element={
          API.authRequired
            ? (
              <LoginGate
                onSuccess={() => {
                  setTick((t) => t + 1);
                  navigate('/', { replace: true });
                }}
              />
            )
            : <Navigate to="/" replace />
        }
      />
      <Route path="/report" element={protect(<Report />)} />
      <Route path="/scan" element={protect(<Scan />)} />
      <Route path="/admin" element={protect(<Admin />)} />
    </Routes>
  );
}
