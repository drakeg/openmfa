import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter, Route, Routes } from "react-router-dom";
import Admin from "./admin/Admin";
import Authenticator from "./authenticator/Authenticator";
import Helpdesk from "./helpdesk/Helpdesk";
import Portal from "./portal/Portal";
import Sso, { SignedOut } from "./portal/Sso";
import "./styles.css";
import { BrandProvider, ConfirmProvider, ThemeProvider, ToastProvider } from "./ui";

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ThemeProvider>
    <BrandProvider>
      <ToastProvider>
      <ConfirmProvider>
        <BrowserRouter>
          <Routes>
            <Route path="/" element={<Portal />} />
            <Route path="/enroll" element={<Portal inviteToken={location.hash.slice(1)} />} />
            <Route path="/sso" element={<Sso />} />
            <Route path="/signed-out" element={<SignedOut />} />
            <Route path="/authenticator" element={<Authenticator />} />
            <Route path="/helpdesk/*" element={<Helpdesk />} />
            <Route path="/admin/*" element={<Admin />} />
            <Route path="*" element={<Portal />} />
          </Routes>
        </BrowserRouter>
      </ConfirmProvider>
      </ToastProvider>
    </BrandProvider>
    </ThemeProvider>
  </React.StrictMode>,
);
