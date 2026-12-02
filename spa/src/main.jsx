import React from "react";
import ReactDOM from "react-dom/client";
import { BrowserRouter } from "react-router-dom";
import App from "./App";
import { initKeycloak } from "./keycloak";
import "./styles.css";

const root = ReactDOM.createRoot(document.getElementById("root"));

initKeycloak()
  .then(() => {
    root.render(
      <BrowserRouter>
        <App />
      </BrowserRouter>,
    );
  })
  .catch((err) => {
    root.render(<div className="fatal">Не вдалося під'єднатися до Keycloak: {String(err?.error ?? err)}</div>);
  });
