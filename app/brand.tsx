import Image from "next/image";
import logo from "./seqmo-logo.png";

export function Brand() {
  return <Image className="wordmark" src={logo} alt="seQmo." unoptimized />;
}
