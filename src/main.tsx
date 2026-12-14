import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import './index.css';
import { isNativeCapacitorRuntime } from './config/relayEndpoint';

if ('serviceWorker' in navigator) {
  window.addEventListener('load', () => {
    if (isNativeCapacitorRuntime()) {
      navigator.serviceWorker
        .getRegistrations()
        .then((regs) => Promise.all(regs.map((r) => r.unregister())))
        .catch(() => undefined);
    } else {
      navigator.serviceWorker.register('/sw.js').catch(() => undefined);
    }
  });
}

createRoot(document.getElementById('root')!).render(<App />);
