"use client";
import { useEffect, useState } from "react";
import Preloader from "@/components/layout/preloader";
import { AnimatePresence, motion } from "framer-motion";
import Header from "@/components/layout/landing/header";
import Hero from "@/components/layout/landing/hero";


export default function Page() {
  const [isLoading, setIsLoading] = useState(true);
  useEffect(() => {
    document.body.style.overflow = "hidden";
    setTimeout(() => {
      setIsLoading(false);
      document.body.style.cursor = "default";
      document.body.style.overflow = "";
      window.scrollTo(0, 0);
    }, 2000);
  }, []);

  return (
    <main className="new-container relative border-none! sm:border-dashed!">
      <AnimatePresence mode="wait">
        {isLoading && <Preloader />}
      </AnimatePresence>
      <motion.div
        className="w-full"
        initial={{ y: 100, opacity: 0 }}
        animate={
          !isLoading
            ? {
                y: 0,
                opacity: 1,
                transition: {
                  duration: 0.8,
                  ease: [0.76, 0, 0.24, 1],
                  delay: 0.2,
                },
              }
            : {}
        }
      >
        <Header />
        <Hero />
      </motion.div>
    </main>
  );
}
