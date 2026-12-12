import { useState } from "react";
import { createRoot } from "react-dom/client";
import { BrandMark } from "./icons";
import { pick, setLang } from "./i18n";
import { Button } from "./ui";
import "./styles.css";
import { ResearchPage } from "./pages/research/ResearchPage";

function Presentation() {
  const [arabic, setArabic] = useState(true);
  const [dark, setDark] = useState(false);
  setLang(arabic ? "ar" : "en");
  document.documentElement.dataset.theme = dark ? "dark" : "light";
  document.title = pick(["Project evaluation", "التقييم العلمي"]) + " · Secure Code Analyzer";
  return <>
    <div className="rs-standalone rs-screen">
      <BrandMark />
      <strong className="grow">Secure Code Analyzer</strong>
      <Button icon="lang" onClick={() => setArabic(!arabic)}>{arabic ? "English" : "العربية"}</Button>
      <Button title={pick(["Change theme", "تغيير المظهر"])} icon={dark ? "sun" : "moon"} onClick={() => setDark(!dark)} />
    </div>
    <ResearchPage />
  </>;
}

createRoot(document.getElementById("root")!).render(<Presentation />);
