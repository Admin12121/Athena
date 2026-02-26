import { Button } from "@/components/ui/button";
import Image from "next/image";
import Link from "next/link";
import { ModeSwitcher } from "./mode-switch";

const Header = () => {
  return (
    <div className="flex h-16 items-center justify-between border-b border-dashed px-4">
      <Link className="flex flex-row items-center gap-2" href={"/"}>
        <Image src="/official/logo.png" alt="logo" width={32} height={32}  className="dark:invert"/>
        <span className="instrument-serif text-xl font-semibold">
          Athena
        </span>
      </Link>
      <div className="flex flex-row items-center gap-3">
        <ModeSwitcher />
        <Link href={"/login"}>
          <Button variant="secondary">
            <span>Dashboard</span>
          </Button>
        </Link>
      </div>
    </div>
  );
};

export default Header;

