from fpdf import FPDF
from datetime import datetime
import os
import sys
from core.config import load_config
from PIL import Image
import tempfile

# Force UTF-8 for print
sys.stdout.reconfigure(encoding='utf-8')

# Helper for Logo Transparency
def process_logo_transparency(input_path):
    try:
        if not os.path.exists(input_path): return input_path
        
        img = Image.open(input_path)
        img = img.convert("RGBA")
        datas = img.getdata()
        
        new_data = []
        for item in datas:
            # Thresholding: if nearly white (>240), make transparent
            if item[0] > 240 and item[1] > 240 and item[2] > 240:
                new_data.append((255, 255, 255, 0))
            else:
                new_data.append(item)
        
        img.putdata(new_data)
        
        # Save to temp
        out_path = os.path.join(tempfile.gettempdir(), "syntax_clean_logo.png")
        img.save(out_path, "PNG")
        return out_path
    except Exception as e:
        print(f"Logo Processing Error: {e}")
        return input_path

class SecurityReport(FPDF):
    def __init__(self):
        super().__init__()
        self.config = load_config()
        self.set_auto_page_break(auto=True, margin=15)
        self.title_val = "SyntaX Code Security"
        self.subtitle_val = "Static Analysis & Supply Chain Defense"
        self.date_val = datetime.now().strftime("%Y-%m-%d %H:%M")
        
        # Paths
        base_dir = os.path.dirname(os.path.dirname(__file__))
        self.asset_bg = os.path.join(base_dir, 'static', 'bg_sidebar.png')
        
        # Process Logo dynamically
        raw_logo = os.path.join(base_dir, 'static', 'logo_office.jpg')
        self.asset_logo = process_logo_transparency(raw_logo)

        # Colors (Institutional Blue Theme)
        self.col_header_bg = (10, 40, 90)    # Navy
        self.col_page_bg = (240, 245, 255)   # Light Blue
        self.col_primary = (10, 40, 90)      # Navy Text
        self.col_accent = (0, 100, 200)      # Bright Blue

    def header(self):
        # Draw Background Color on every page (except cover which overrides)
        if self.page_no() > 1:
            # Full page fill color
            self.set_fill_color(*self.col_page_bg)
            self.rect(0, 0, 210, 297, 'F')
            
            # Header Strip
            self.set_fill_color(*self.col_header_bg)
            self.rect(0, 0, 210, 25, 'F')
            
            # Logo Mini (Use the processed transparent one)
            # Add White Circle backing (Sticker effect)
            self.set_fill_color(255, 255, 255)
            self.ellipse(10, 5, 15, 15, 'F')
            
            if os.path.exists(self.asset_logo):
                self.image(self.asset_logo, 10, 5, 15)
            
            # Text (Aligned below logo?) User said "sottostante a Direzione..."
            # It already is ln=True. Maybe they want them closer? shrinking font.
            self.set_y(8)
            self.set_x(30)
            self.set_font('helvetica', 'B', 12)
            self.set_text_color(255, 255, 255)
            self.cell(0, 5, "Direzione Centrale Polizia Criminale", ln=True)
            
            self.set_x(30) # Maintain indentation
            self.set_font('helvetica', '', 9)
            self.set_text_color(200, 220, 255)
            self.cell(0, 5, "Ufficio Protezione Dati", ln=True)
            self.ln(10)

    def footer(self):
        if self.page_no() > 1:
            self.set_y(-15)
            self.set_font('helvetica', 'B', 8)
            self.set_text_color(*self.col_primary)
            self.cell(0, 10, f'CONFIDENTIAL // Page {self.page_no()}', align='C')

    def sanitize(self, text):
        if not isinstance(text, str): return str(text)
        return text.encode('ascii', 'replace').decode('ascii')

    def cover_page(self, target):
        self.add_page()
        
        # 0. Base Color (Navy Blue) - Fills gaps
        self.set_fill_color(10, 40, 90)
        self.rect(0, 0, 210, 297, 'F')
        
        # 1. Background Image (Top Section)
        if os.path.exists(self.asset_bg):
            self.image(self.asset_bg, 0, 0, 210)
            
        # [Moved] Logo Drawing Block will go AFTER footer

            
        # 3. Navy Blue Footer (Bottom)
        self.set_y(190)
        self.set_fill_color(10, 40, 90) # Navy
        self.rect(0, 190, 210, 107, 'F') # To page bottom

        # 2. Transparent Logo with White Circle Background (MOVED HERE)
        # Drawn AFTER footer to float on top (Z-Index Fix)
        self.set_fill_color(255, 255, 255)
        self.ellipse(70, 135, 70, 70, 'F')
        
        if os.path.exists(self.asset_logo):
            self.image(self.asset_logo, 70, 135, 70)
        
        # Titles
        self.set_y(210)
        self.set_text_color(255, 255, 255)
        self.set_font('helvetica', 'B', 26)
        self.cell(0, 15, "SAST REPORT", ln=True, align='C')
        
        self.set_font('helvetica', '', 14)
        self.set_text_color(200, 220, 255)
        self.cell(0, 10, "Analisi Statica e Vulnerabilità del Codice", ln=True, align='C')
        
        # Metadata
        self.set_y(250)
        self.set_font('courier', '', 11)
        self.set_text_color(255, 255, 255)
        
        try:
            safe = self.sanitize(target)
            self.cell(0, 6, f"TARGET: {safe}", ln=True, align='C')
        except: pass
        
        timestamp = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
        self.cell(0, 6, f"DATA:   {timestamp}", ln=True, align='C')
        self.cell(0, 6, f"AGENT:  SyntaX v2.3 (Enterprise)", ln=True, align='C')



    def summary_page(self, findings):
        self.add_page()
        
        # Title
        self.set_font('helvetica', 'B', 16)
        self.set_text_color(*self.col_primary)
        self.cell(0, 10, "Executive Summary & Statistics", ln=True)
        self.ln(5)
        
        # Calculate Stats
        stats = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}
        total = 0
        
        for f in findings:
            extra = f.get('extra', {})
            sev = extra.get('severity', 'INFO').upper()
            
            # Metadata override check
            if extra.get('metadata', {}).get('impact') == 'CRITICAL':
                sev = "CRITICAL"
            
            # Normalize Severities (Semgrep uses ERROR/WARNING, we use HIGH/MEDIUM)
            if sev == 'ERROR': sev = 'HIGH'
            if sev == 'WARNING': sev = 'MEDIUM'
                
            if sev in stats:
                stats[sev] += 1
            else:
                stats["INFO"] += 1 # Fallback
            total += 1
            
        # Draw Dashboard Box
        self.set_fill_color(245, 245, 250)
        self.set_draw_color(200, 200, 220)
        self.rect(10, 45, 190, 80, 'FD')
        
        # Table Header
        self.set_y(50)
        self.set_x(15)
        self.set_font('helvetica', 'B', 12)
        self.cell(100, 10, "Vulnerability Category", border='B')
        self.cell(40, 10, "Count", border='B', align='C')
        self.cell(40, 10, "Risk Level", border='B', align='C')
        self.ln(12)
        
        # Table Rows
        configs = [
            ("CRITICAL", (220, 20, 60)), 
            ("HIGH", (255, 140, 0)),
            ("MEDIUM", (255, 215, 0)),
            ("LOW", (30, 144, 255))
        ]
        
        for sev, col in configs:
            count = stats[sev]
            self.set_x(15)
            self.set_font('helvetica', '', 11)
            self.set_text_color(50, 50, 50)
            self.cell(100, 8, f"{sev} Severity Issues")
            
            self.set_font('helvetica', 'B', 11)
            self.cell(40, 8, str(count), align='C')
            
            # Risk Indicator
            self.set_fill_color(*col)
            self.cell(5, 8, "", ln=0) # Spacer
            self.rect(self.get_x() + 15, self.get_y()+2, 10, 4, 'F')
            self.ln(8)
            
        # Total
        self.ln(2)
        self.set_x(15)
        self.set_draw_color(150, 150, 150)
        self.line(15, self.get_y(), 195, self.get_y())
        self.ln(2)
        self.set_x(15)
        self.set_font('helvetica', 'B', 12)
        self.set_text_color(*self.col_primary)
        self.cell(100, 10, "TOTAL ISSUES FOUND")
        self.cell(40, 10, str(total), align='C')
        
        # Forecast / Conclusion Text
        self.ln(40)
        self.set_x(10)
        self.set_font('helvetica', 'B', 14)
        self.cell(0, 10, "Impact Forecast", ln=True)
        
        self.set_font('helvetica', '', 11)
        self.set_text_color(60, 70, 80)
        text = (
            f"The analysis identified {total} security issues. "
            f"Critical and High severity issues ({stats['CRITICAL'] + stats['HIGH']}) represent immediate "
            "risks to system integrity and data confidentiality. \n\n"
            "Special attention should be paid to the 'Insider Threat' indicators found in the forensic checks, "
            "as these bypass traditional security layers."
        )
        self.multi_cell(0, 6, text)
        self.ln(10)


    def detailed_findings(self, findings):
        self.add_page()
        
        self.set_font('helvetica', 'B', 16)
        self.set_text_color(*self.col_primary)
        self.cell(0, 10, "Dettaglio Vulnerabilità", ln=True)
        self.ln(5)
        
        if not findings:
            self.set_font('helvetica', 'I', 12)
            self.cell(0, 10, "Nessuna vulnerabilità rilevata.", ln=True)
            return

        # Sort
        def sort_key(x):
            sev = x.get('extra', {}).get('severity', 'INFO')
            if x.get('extra', {}).get('metadata', {}).get('impact') == 'CRITICAL': return 5
            if sev == 'CRITICAL': return 4
            if sev in ['HIGH', 'ERROR']: return 3
            if sev in ['MEDIUM', 'WARNING']: return 2
            return 1
        findings.sort(key=sort_key, reverse=True)

        for idx, f in enumerate(findings, 1):
            try:
                # Page Break Logic
                if self.get_y() > 240:
                    self.add_page()
                
                # Data
                extra = f.get('extra', {})
                severity = extra.get('severity', 'INFO')
                metadata = extra.get('metadata', {})
                message = self.sanitize(extra.get('message', ''))
                path = self.sanitize(f.get('path', ''))
                line = f.get('start', {}).get('line', '?')
                
                is_crit = (metadata.get('impact') == 'CRITICAL') or (severity == 'CRITICAL')
                
                # Draw Card Background (White on Blue Page)
                card_y = self.get_y()
                self.set_fill_color(255, 255, 255)
                # Border color depending on severity?
                if is_crit: self.set_draw_color(200, 0, 0)
                else: self.set_draw_color(200, 200, 220)
                
                # Estimate height based on content? F2PDF auto-height is tricky, we fix height or dynamic.
                # Simplified: Header + Text + Code. 
                # We just draw content, maybe a rect frame?
                # Let's just use the left bar strip.
                
                # Severity Color Strip
                strip_col = (50, 50, 50)
                if is_crit: strip_col = (220, 20, 60) # Crimson
                elif severity in ['HIGH', 'ERROR']: strip_col = (255, 140, 0) # Dark Orange
                elif severity in ['MEDIUM', 'WARNING']: strip_col = (255, 215, 0) # Gold
                elif severity in ['LOW', 'INFO']: strip_col = (30, 144, 255) # DodgerBlue
                
                self.set_fill_color(*strip_col)
                self.rect(10, card_y, 2, 8, 'F') # Small strip indicator
                
                # Severity Label
                self.set_xy(15, card_y)
                self.set_font('helvetica', 'B', 10)
                self.set_text_color(*strip_col)
                self.cell(30, 8, severity.upper(), ln=0)
                
                # File Path
                self.set_font('helvetica', 'B', 10)
                self.set_text_color(*self.col_primary)
                self.cell(0, 8, f"{os.path.basename(path)} : {line}", ln=1)
                
                # Description
                self.set_x(15)
                self.set_font('helvetica', '', 10)
                self.set_text_color(60, 70, 80)
                self.multi_cell(0, 5, message[:500])
                
                # Code
                lines = extra.get('lines', '')
                if lines:
                    self.ln(2)
                    self.set_x(15)
                    self.set_font('courier', '', 9)
                    self.set_fill_color(240, 240, 245) # Light grey box
                    self.set_text_color(0, 0, 0)
                    self.multi_cell(0, 4, self.sanitize(lines)[:400], fill=True)
                
                self.ln(8)
                self.set_draw_color(220, 220, 230)
                self.line(10, self.get_y(), 200, self.get_y()) # Separator
                self.ln(5)

            except Exception:
                continue

def generate_pdf(scan_data, output_path):
    try:
        pdf = SecurityReport()
        target = scan_data.get('scan_info', {}).get('target', 'Unknown')
        pdf.cover_page(target)
        findings = scan_data.get('findings', [])
        pdf.summary_page(findings)
        pdf.detailed_findings(findings)
        pdf.output(output_path)
        return output_path
    except Exception as e:
        print(f"PDF Error: {e}")
        raise
