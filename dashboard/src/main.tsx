import "@fontsource-variable/archivo/wdth.css";
import "./styles.css";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import { App } from "./App.tsx";
import { explainMistakes } from "./ui.tsx";

const root = document.getElementById("root");
if (!root) throw new Error("index.html has no element #root");
explainMistakes();
createRoot(root).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
