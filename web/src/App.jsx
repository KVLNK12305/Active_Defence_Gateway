import React, { useState, useEffect } from 'react';
import Navbar from './components/Navbar';
import Hero from './components/Hero';
import ResearchGradeRationale from './components/ResearchGradeRationale';
import PipelineExplorer from './components/PipelineExplorer';
import LiveSimulator from './components/LiveSimulator';
import MtdVisualizer from './components/MtdVisualizer';
import TarpitDynamics from './components/TarpitDynamics';
import BenchmarkMatrix from './components/BenchmarkMatrix';
import GlossarySection from './components/GlossarySection';
import Footer from './components/Footer';

export default function App() {
  const [activeSection, setActiveSection] = useState('overview');

  useEffect(() => {
    const handleScroll = () => {
      const sections = ['overview', 'research', 'pipeline', 'simulator', 'mtd', 'tarpit', 'benchmarks', 'glossary'];
      const scrollPos = window.scrollY + 200;

      for (let i = sections.length - 1; i >= 0; i--) {
        const el = document.getElementById(sections[i]);
        if (el && el.offsetTop <= scrollPos) {
          setActiveSection(sections[i]);
          break;
        }
      }
    };

    window.addEventListener('scroll', handleScroll, { passive: true });
    return () => window.removeEventListener('scroll', handleScroll);
  }, []);

  return (
    <div className="min-h-screen flex flex-col bg-surface-0 text-accent">
      <Navbar activeSection={activeSection} />
      <main className="flex-1">
        <Hero />
        <div className="section-divider max-w-6xl mx-auto" />
        <ResearchGradeRationale />
        <div className="section-divider max-w-6xl mx-auto" />
        <PipelineExplorer />
        <div className="section-divider max-w-6xl mx-auto" />
        <LiveSimulator />
        <div className="section-divider max-w-6xl mx-auto" />
        <MtdVisualizer />
        <div className="section-divider max-w-6xl mx-auto" />
        <TarpitDynamics />
        <div className="section-divider max-w-6xl mx-auto" />
        <BenchmarkMatrix />
        <div className="section-divider max-w-6xl mx-auto" />
        <GlossarySection />
      </main>
      <Footer />
    </div>
  );
}
