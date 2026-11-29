import React from 'react';
import ReactDOM from 'react-dom/client';
import '../popup/style.css';
import { ConsentApp } from './ConsentApp';

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <ConsentApp />
  </React.StrictMode>,
);
