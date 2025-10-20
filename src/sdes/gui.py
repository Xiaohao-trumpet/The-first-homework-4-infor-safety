"""
S-DES PyQt5 GUI Application

This module provides a graphical user interface for S-DES operations
including block encryption/decryption and ASCII text processing.
"""

import sys
import os
import traceback
from typing import Optional

try:
    from PyQt5.QtWidgets import (
        QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
        QTabWidget, QLabel, QLineEdit, QPushButton, QTextEdit,
        QGroupBox, QGridLayout, QMessageBox, QStatusBar, QFileDialog,
        QSpinBox, QProgressBar, QDialog, QDialogButtonBox
    )
    from PyQt5.QtCore import Qt, QThread, pyqtSignal
    from PyQt5.QtGui import QFont, QPixmap, QPalette, QColor
except ImportError:
    print("PyQt5 not found. Please install it with: conda install pyqt5")
    sys.exit(1)

from .sdes_core import encrypt_block8_with_master_key, decrypt_block8_with_master_key
from .ascii_mode import encrypt_text_to_string, decrypt_text_to_string
from .brute_force import brute_force_with_timing, save_timing_log
from .permutations import validate_binary_string


class BruteForceThread(QThread):
    """Thread for running brute force attacks without blocking the GUI."""
    
    progress = pyqtSignal(str)
    finished = pyqtSignal(dict)
    error = pyqtSignal(str)
    
    def __init__(self, pairs, workers=None):
        super().__init__()
        self.pairs = pairs
        self.workers = workers
    
    def run(self):
        try:
            self.progress.emit("Starting brute force attack...")
            timing_info = brute_force_with_timing(self.pairs, self.workers)
            self.finished.emit(timing_info)
        except Exception as e:
            self.error.emit(str(e))


class HelpDialog(QDialog):
    """Help dialog with usage instructions."""
    
    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("S-DES Help")
        self.setModal(True)
        self.resize(500, 400)
        
        layout = QVBoxLayout()
        
        help_text = QTextEdit()
        help_text.setReadOnly(True)
        help_text.setHtml("""
        <h2>S-DES GUI Help</h2>
        
        <h3>Block Tab</h3>
        <ul>
        <li><b>Plaintext/Ciphertext:</b> Enter 8-bit binary strings (e.g., 11010111)</li>
        <li><b>Key:</b> Enter 10-bit binary string (e.g., 1010000010)</li>
        <li><b>Encrypt:</b> Convert plaintext to ciphertext using the key</li>
        <li><b>Decrypt:</b> Convert ciphertext to plaintext using the key</li>
        <li><b>Copy:</b> Copy result to clipboard</li>
        </ul>
        
        <h3>ASCII Tab</h3>
        <ul>
        <li><b>Input Text:</b> Enter any text to encrypt/decrypt</li>
        <li><b>Key:</b> Enter 10-bit binary string</li>
        <li><b>Encrypt Text:</b> Encrypt each byte of input independently</li>
        <li><b>Decrypt Text:</b> Decrypt each byte of input independently</li>
        <li><b>Note:</b> Encrypted text may contain non-printable characters</li>
        </ul>
        
        <h3>Brute Force Tab</h3>
        <ul>
        <li><b>Plaintext-Ciphertext Pairs:</b> Enter known pairs for attack</li>
        <li><b>Workers:</b> Number of threads to use (0 = auto)</li>
        <li><b>Start Attack:</b> Search all 1024 possible keys</li>
        <li><b>Save Log:</b> Export timing results to file</li>
        </ul>
        
        <h3>Input Validation</h3>
        <ul>
        <li>Binary strings must contain only '0' and '1'</li>
        <li>8-bit strings: exactly 8 characters</li>
        <li>10-bit strings: exactly 10 characters</li>
        <li>Invalid inputs are highlighted in red</li>
        </ul>
        """)
        
        layout.addWidget(help_text)
        
        buttons = QDialogButtonBox(QDialogButtonBox.Ok)
        buttons.accepted.connect(self.accept)
        layout.addWidget(buttons)
        
        self.setLayout(layout)


class SDESMainWindow(QMainWindow):
    """Main window for the S-DES GUI application."""
    
    def __init__(self):
        super().__init__()
        self.setWindowTitle("S-DES (Simplified Data Encryption Standard)")
        self.setGeometry(100, 100, 800, 600)
        
        # Create central widget and main layout
        central_widget = QWidget()
        self.setCentralWidget(central_widget)
        
        # Create status bar
        self.status_bar = QStatusBar()
        self.setStatusBar(self.status_bar)
        self.status_bar.showMessage("Ready")
        
        # Create tab widget
        self.tab_widget = QTabWidget()
        central_widget_layout = QVBoxLayout(central_widget)
        central_widget_layout.addWidget(self.tab_widget)
        
        # Create tabs
        self.create_block_tab()
        self.create_ascii_tab()
        self.create_brute_force_tab()
        
        # Create menu bar
        self.create_menu_bar()
        
        # Apply styling
        self.apply_styling()
    
    def create_menu_bar(self):
        """Create the menu bar with help and screenshot options."""
        menubar = self.menuBar()
        
        # Help menu
        help_menu = menubar.addMenu('Help')
        
        help_action = help_menu.addAction('How to Use')
        help_action.triggered.connect(self.show_help)
        
        screenshot_action = help_menu.addAction('Save Screenshot')
        screenshot_action.triggered.connect(self.save_screenshot)
        
        about_action = help_menu.addAction('About')
        about_action.triggered.connect(self.show_about)
    
    def create_block_tab(self):
        """Create the block encryption/decryption tab."""
        block_tab = QWidget()
        self.tab_widget.addTab(block_tab, "Block")
        
        layout = QVBoxLayout(block_tab)
        
        # Input group
        input_group = QGroupBox("Input")
        input_layout = QGridLayout(input_group)
        
        # Plaintext input
        input_layout.addWidget(QLabel("Plaintext (8-bit):"), 0, 0)
        self.block_plaintext = QLineEdit()
        self.block_plaintext.setPlaceholderText("e.g., 11010111")
        self.block_plaintext.textChanged.connect(self.validate_block_inputs)
        input_layout.addWidget(self.block_plaintext, 0, 1)
        
        # Ciphertext input
        input_layout.addWidget(QLabel("Ciphertext (8-bit):"), 1, 0)
        self.block_ciphertext = QLineEdit()
        self.block_ciphertext.setPlaceholderText("e.g., 10111101")
        self.block_ciphertext.textChanged.connect(self.validate_block_inputs)
        input_layout.addWidget(self.block_ciphertext, 1, 1)
        
        # Key input
        input_layout.addWidget(QLabel("Key (10-bit):"), 2, 0)
        self.block_key = QLineEdit()
        self.block_key.setPlaceholderText("e.g., 1010000010")
        self.block_key.textChanged.connect(self.validate_block_inputs)
        input_layout.addWidget(self.block_key, 2, 1)
        
        layout.addWidget(input_group)
        
        # Buttons
        button_layout = QHBoxLayout()
        
        self.encrypt_button = QPushButton("Encrypt")
        self.encrypt_button.clicked.connect(self.encrypt_block)
        button_layout.addWidget(self.encrypt_button)
        
        self.decrypt_button = QPushButton("Decrypt")
        self.decrypt_button.clicked.connect(self.decrypt_block)
        button_layout.addWidget(self.decrypt_button)
        
        self.copy_result_button = QPushButton("Copy Result")
        self.copy_result_button.clicked.connect(self.copy_block_result)
        button_layout.addWidget(self.copy_result_button)
        
        layout.addLayout(button_layout)
        
        # Validation labels
        self.block_validation_label = QLabel("")
        self.block_validation_label.setStyleSheet("color: red;")
        layout.addWidget(self.block_validation_label)
        
        # Result display
        result_group = QGroupBox("Result")
        result_layout = QVBoxLayout(result_group)
        
        self.block_result = QTextEdit()
        self.block_result.setReadOnly(True)
        self.block_result.setMaximumHeight(100)
        result_layout.addWidget(self.block_result)
        
        layout.addWidget(result_group)
        
        layout.addStretch()
    
    def create_ascii_tab(self):
        """Create the ASCII text encryption/decryption tab."""
        ascii_tab = QWidget()
        self.tab_widget.addTab(ascii_tab, "ASCII")
        
        layout = QVBoxLayout(ascii_tab)
        
        # Input group
        input_group = QGroupBox("Input")
        input_layout = QGridLayout(input_group)
        
        # Text input
        input_layout.addWidget(QLabel("Input Text:"), 0, 0)
        self.ascii_input = QTextEdit()
        self.ascii_input.setPlaceholderText("Enter text to encrypt/decrypt...")
        self.ascii_input.setMaximumHeight(100)
        input_layout.addWidget(self.ascii_input, 0, 1)
        
        # Key input
        input_layout.addWidget(QLabel("Key (10-bit):"), 1, 0)
        self.ascii_key = QLineEdit()
        self.ascii_key.setPlaceholderText("e.g., 1010000010")
        self.ascii_key.textChanged.connect(self.validate_ascii_inputs)
        input_layout.addWidget(self.ascii_key, 1, 1)
        
        layout.addWidget(input_group)
        
        # Buttons
        button_layout = QHBoxLayout()
        
        self.encrypt_text_button = QPushButton("Encrypt Text")
        self.encrypt_text_button.clicked.connect(self.encrypt_ascii_text)
        button_layout.addWidget(self.encrypt_text_button)
        
        self.decrypt_text_button = QPushButton("Decrypt Text")
        self.decrypt_text_button.clicked.connect(self.decrypt_ascii_text)
        button_layout.addWidget(self.decrypt_text_button)
        
        self.copy_ascii_button = QPushButton("Copy Result")
        self.copy_ascii_button.clicked.connect(self.copy_ascii_result)
        button_layout.addWidget(self.copy_ascii_button)
        
        layout.addLayout(button_layout)
        
        # Validation labels
        self.ascii_validation_label = QLabel("")
        self.ascii_validation_label.setStyleSheet("color: red;")
        layout.addWidget(self.ascii_validation_label)
        
        # Result display
        result_group = QGroupBox("Result")
        result_layout = QVBoxLayout(result_group)
        
        self.ascii_result = QTextEdit()
        self.ascii_result.setReadOnly(True)
        self.ascii_result.setMaximumHeight(150)
        result_layout.addWidget(self.ascii_result)
        
        layout.addWidget(result_group)
        
        layout.addStretch()
    
    def create_brute_force_tab(self):
        """Create the brute force attack tab."""
        brute_tab = QWidget()
        self.tab_widget.addTab(brute_tab, "Brute Force")
        
        layout = QVBoxLayout(brute_tab)
        
        # Input group
        input_group = QGroupBox("Attack Parameters")
        input_layout = QGridLayout(input_group)
        
        # Pairs input
        input_layout.addWidget(QLabel("Known Pairs:"), 0, 0)
        self.brute_pairs = QTextEdit()
        self.brute_pairs.setPlaceholderText("Enter plaintext:ciphertext pairs, one per line\ne.g., 11010111:10111101")
        self.brute_pairs.setMaximumHeight(100)
        input_layout.addWidget(self.brute_pairs, 0, 1)
        
        # Workers input
        input_layout.addWidget(QLabel("Workers:"), 1, 0)
        self.brute_workers = QSpinBox()
        self.brute_workers.setMinimum(0)
        self.brute_workers.setMaximum(32)
        self.brute_workers.setValue(0)
        self.brute_workers.setSpecialValueText("Auto")
        input_layout.addWidget(self.brute_workers, 1, 1)
        
        layout.addWidget(input_group)
        
        # Buttons
        button_layout = QHBoxLayout()
        
        self.start_attack_button = QPushButton("Start Attack")
        self.start_attack_button.clicked.connect(self.start_brute_force)
        button_layout.addWidget(self.start_attack_button)
        
        self.save_log_button = QPushButton("Save Log")
        self.save_log_button.clicked.connect(self.save_brute_force_log)
        self.save_log_button.setEnabled(False)
        button_layout.addWidget(self.save_log_button)
        
        layout.addLayout(button_layout)
        
        # Progress bar
        self.brute_progress = QProgressBar()
        self.brute_progress.setVisible(False)
        layout.addWidget(self.brute_progress)
        
        # Result display
        result_group = QGroupBox("Attack Results")
        result_layout = QVBoxLayout(result_group)
        
        self.brute_result = QTextEdit()
        self.brute_result.setReadOnly(True)
        result_layout.addWidget(self.brute_result)
        
        layout.addWidget(result_group)
        
        # Store timing info for log saving
        self.last_timing_info = None
    
    def apply_styling(self):
        """Apply custom styling to the application."""
        self.setStyleSheet("""
            QMainWindow {
                background-color: #f0f0f0;
            }
            QGroupBox {
                font-weight: bold;
                border: 2px solid #cccccc;
                border-radius: 5px;
                margin-top: 1ex;
                padding-top: 10px;
            }
            QGroupBox::title {
                subcontrol-origin: margin;
                left: 10px;
                padding: 0 5px 0 5px;
            }
            QPushButton {
                background-color: #4CAF50;
                color: white;
                border: none;
                padding: 8px 16px;
                border-radius: 4px;
                font-weight: bold;
            }
            QPushButton:hover {
                background-color: #45a049;
            }
            QPushButton:pressed {
                background-color: #3d8b40;
            }
            QPushButton:disabled {
                background-color: #cccccc;
                color: #666666;
            }
            QLineEdit {
                padding: 5px;
                border: 2px solid #ddd;
                border-radius: 4px;
            }
            QLineEdit:focus {
                border-color: #4CAF50;
            }
            QTextEdit {
                border: 2px solid #ddd;
                border-radius: 4px;
            }
            QTabWidget::pane {
                border: 1px solid #cccccc;
            }
            QTabBar::tab {
                background-color: #e0e0e0;
                padding: 8px 16px;
                margin-right: 2px;
            }
            QTabBar::tab:selected {
                background-color: #4CAF50;
                color: white;
            }
        """)
    
    def validate_block_inputs(self):
        """Validate block tab inputs and update UI accordingly."""
        errors = []
        
        # Validate plaintext
        plaintext = self.block_plaintext.text().strip()
        if plaintext:
            try:
                validate_binary_string(plaintext, 8)
                self.block_plaintext.setStyleSheet("")
            except ValueError:
                self.block_plaintext.setStyleSheet("border: 2px solid red;")
                errors.append("Plaintext must be 8-bit binary")
        
        # Validate ciphertext
        ciphertext = self.block_ciphertext.text().strip()
        if ciphertext:
            try:
                validate_binary_string(ciphertext, 8)
                self.block_ciphertext.setStyleSheet("")
            except ValueError:
                self.block_ciphertext.setStyleSheet("border: 2px solid red;")
                errors.append("Ciphertext must be 8-bit binary")
        
        # Validate key
        key = self.block_key.text().strip()
        if key:
            try:
                validate_binary_string(key, 10)
                self.block_key.setStyleSheet("")
            except ValueError:
                self.block_key.setStyleSheet("border: 2px solid red;")
                errors.append("Key must be 10-bit binary")
        
        # Update validation label
        if errors:
            self.block_validation_label.setText("Errors: " + "; ".join(errors))
        else:
            self.block_validation_label.setText("")
        
        # Enable/disable buttons
        key_valid = key and not errors
        plaintext_valid = plaintext and "Plaintext" not in str(errors)
        ciphertext_valid = ciphertext and "Ciphertext" not in str(errors)
        
        self.encrypt_button.setEnabled(key_valid and plaintext_valid)
        self.decrypt_button.setEnabled(key_valid and ciphertext_valid)
    
    def validate_ascii_inputs(self):
        """Validate ASCII tab inputs."""
        key = self.ascii_key.text().strip()
        if key:
            try:
                validate_binary_string(key, 10)
                self.ascii_key.setStyleSheet("")
                self.ascii_validation_label.setText("")
                
                text_present = bool(self.ascii_input.toPlainText().strip())
                self.encrypt_text_button.setEnabled(text_present)
                self.decrypt_text_button.setEnabled(text_present)
            except ValueError:
                self.ascii_key.setStyleSheet("border: 2px solid red;")
                self.ascii_validation_label.setText("Key must be 10-bit binary")
                self.encrypt_text_button.setEnabled(False)
                self.decrypt_text_button.setEnabled(False)
        else:
            self.encrypt_text_button.setEnabled(False)
            self.decrypt_text_button.setEnabled(False)
    
    def encrypt_block(self):
        """Encrypt a block using the current inputs."""
        try:
            plaintext = self.block_plaintext.text().strip()
            key = self.block_key.text().strip()
            
            ciphertext = encrypt_block8_with_master_key(plaintext, key)
            self.block_ciphertext.setText(ciphertext)
            
            result_text = f"Encrypted: {plaintext} → {ciphertext}\nKey: {key}"
            self.block_result.setText(result_text)
            
            self.status_bar.showMessage("Block encryption completed")
            
        except Exception as e:
            self.show_error("Encryption Error", str(e))
    
    def decrypt_block(self):
        """Decrypt a block using the current inputs."""
        try:
            ciphertext = self.block_ciphertext.text().strip()
            key = self.block_key.text().strip()
            
            plaintext = decrypt_block8_with_master_key(ciphertext, key)
            self.block_plaintext.setText(plaintext)
            
            result_text = f"Decrypted: {ciphertext} → {plaintext}\nKey: {key}"
            self.block_result.setText(result_text)
            
            self.status_bar.showMessage("Block decryption completed")
            
        except Exception as e:
            self.show_error("Decryption Error", str(e))
    
    def copy_block_result(self):
        """Copy block result to clipboard."""
        clipboard = QApplication.clipboard()
        clipboard.setText(self.block_result.toPlainText())
        self.status_bar.showMessage("Result copied to clipboard")
    
    def encrypt_ascii_text(self):
        """Encrypt ASCII text."""
        try:
            text = self.ascii_input.toPlainText()
            key = self.ascii_key.text().strip()
            
            encrypted = encrypt_text_to_string(text, key)
            
            result_text = f"Original text ({len(text)} chars):\n{text}\n\n"
            result_text += f"Encrypted text:\n{encrypted}\n\n"
            result_text += f"Key: {key}"
            
            self.ascii_result.setText(result_text)
            self.status_bar.showMessage("Text encryption completed")
            
        except Exception as e:
            self.show_error("Text Encryption Error", str(e))
    
    def decrypt_ascii_text(self):
        """Decrypt ASCII text."""
        try:
            text = self.ascii_input.toPlainText()
            key = self.ascii_key.text().strip()
            
            decrypted = decrypt_text_to_string(text, key)
            
            result_text = f"Encrypted text ({len(text)} chars):\n{text}\n\n"
            result_text += f"Decrypted text:\n{decrypted}\n\n"
            result_text += f"Key: {key}"
            
            self.ascii_result.setText(result_text)
            self.status_bar.showMessage("Text decryption completed")
            
        except Exception as e:
            self.show_error("Text Decryption Error", str(e))
    
    def copy_ascii_result(self):
        """Copy ASCII result to clipboard."""
        clipboard = QApplication.clipboard()
        clipboard.setText(self.ascii_result.toPlainText())
        self.status_bar.showMessage("Result copied to clipboard")
    
    def start_brute_force(self):
        """Start brute force attack."""
        try:
            # Parse pairs
            pairs_text = self.brute_pairs.toPlainText().strip()
            if not pairs_text:
                self.show_error("Input Error", "Please enter at least one plaintext:ciphertext pair")
                return
            
            pairs = []
            for line in pairs_text.split('\n'):
                line = line.strip()
                if not line:
                    continue
                
                if ':' not in line:
                    self.show_error("Input Error", f"Invalid pair format: {line}\nUse format: plaintext:ciphertext")
                    return
                
                parts = line.split(':')
                if len(parts) != 2:
                    self.show_error("Input Error", f"Invalid pair format: {line}")
                    return
                
                plaintext, ciphertext = parts[0].strip(), parts[1].strip()
                
                try:
                    validate_binary_string(plaintext, 8)
                    validate_binary_string(ciphertext, 8)
                except ValueError as e:
                    self.show_error("Input Error", f"Invalid binary string in pair {line}: {e}")
                    return
                
                pairs.append((plaintext, ciphertext))
            
            if not pairs:
                self.show_error("Input Error", "No valid pairs found")
                return
            
            # Get worker count
            workers = self.brute_workers.value() if self.brute_workers.value() > 0 else None
            
            # Disable UI and show progress
            self.start_attack_button.setEnabled(False)
            self.brute_progress.setVisible(True)
            self.brute_progress.setRange(0, 0)  # Indeterminate progress
            
            # Start attack thread
            self.attack_thread = BruteForceThread(pairs, workers)
            self.attack_thread.progress.connect(self.update_brute_force_progress)
            self.attack_thread.finished.connect(self.brute_force_finished)
            self.attack_thread.error.connect(self.brute_force_error)
            self.attack_thread.start()
            
        except Exception as e:
            self.show_error("Attack Error", str(e))
    
    def update_brute_force_progress(self, message):
        """Update brute force progress."""
        self.status_bar.showMessage(message)
    
    def brute_force_finished(self, timing_info):
        """Handle brute force completion."""
        self.last_timing_info = timing_info
        
        # Re-enable UI
        self.start_attack_button.setEnabled(True)
        self.brute_progress.setVisible(False)
        self.save_log_button.setEnabled(True)
        
        # Display results
        result_text = f"Brute Force Attack Results\n"
        result_text += f"=" * 30 + "\n\n"
        result_text += f"Start Time: {timing_info['start_timestamp']}\n"
        result_text += f"End Time: {timing_info['end_timestamp']}\n"
        result_text += f"Duration: {timing_info['duration']:.3f} seconds\n"
        result_text += f"Pairs Tested: {timing_info['pairs_tested']}\n"
        result_text += f"Workers: {timing_info['workers_used'] or 'auto'}\n\n"
        
        if timing_info['valid_keys']:
            result_text += f"Keys Found: {len(timing_info['valid_keys'])}\n"
            result_text += f"First Key: {timing_info['valid_keys'][0]} "
            result_text += f"(binary: {format(timing_info['valid_keys'][0], '010b')})\n"
            
            if len(timing_info['valid_keys']) > 1:
                result_text += f"All Keys: {timing_info['valid_keys']}\n"
        else:
            result_text += "No valid keys found!\n"
        
        self.brute_result.setText(result_text)
        self.status_bar.showMessage("Brute force attack completed")
    
    def brute_force_error(self, error_msg):
        """Handle brute force error."""
        self.start_attack_button.setEnabled(True)
        self.brute_progress.setVisible(False)
        self.show_error("Brute Force Error", error_msg)
    
    def save_brute_force_log(self):
        """Save brute force timing log to file."""
        if not self.last_timing_info:
            self.show_error("No Data", "No brute force results to save")
            return
        
        try:
            filename, _ = QFileDialog.getSaveFileName(
                self, "Save Timing Log", "bruteforce_time.txt", "Text Files (*.txt)"
            )
            
            if filename:
                save_timing_log(self.last_timing_info, filename)
                self.status_bar.showMessage(f"Log saved to {filename}")
        
        except Exception as e:
            self.show_error("Save Error", str(e))
    
    def save_screenshot(self):
        """Save a screenshot of the current window."""
        try:
            # Ensure screenshots directory exists
            os.makedirs("assets/screenshots", exist_ok=True)
            
            # Generate filename with timestamp
            import time
            timestamp = time.strftime("%Y%m%d_%H%M%S")
            filename = f"assets/screenshots/sdes_gui_{timestamp}.png"
            
            # Take screenshot
            pixmap = self.grab()
            pixmap.save(filename)
            
            self.status_bar.showMessage(f"Screenshot saved to {filename}")
            
        except Exception as e:
            self.show_error("Screenshot Error", str(e))
    
    def show_help(self):
        """Show help dialog."""
        help_dialog = HelpDialog(self)
        help_dialog.exec_()
    
    def show_about(self):
        """Show about dialog."""
        QMessageBox.about(self, "About S-DES", 
                         "S-DES (Simplified Data Encryption Standard)\n\n"
                         "Educational implementation of the S-DES algorithm\n"
                         "with 8-bit blocks and 10-bit keys.\n\n"
                         "Version 1.0.0\n"
                         "Information Security Introduction Assignment")
    
    def show_error(self, title, message):
        """Show error message dialog."""
        QMessageBox.critical(self, title, message)
        self.status_bar.showMessage(f"Error: {title}")
    
    def closeEvent(self, event):
        """Handle window close event."""
        # Stop any running threads
        if hasattr(self, 'attack_thread') and self.attack_thread.isRunning():
            self.attack_thread.terminate()
            self.attack_thread.wait()
        
        event.accept()


def main():
    """Main entry point for the GUI application."""
    app = QApplication(sys.argv)
    app.setApplicationName("S-DES")
    app.setApplicationVersion("1.0.0")
    
    # Set application icon if available
    try:
        app.setWindowIcon(QApplication.style().standardIcon(QApplication.style().SP_ComputerIcon))
    except:
        pass
    
    window = SDESMainWindow()
    window.show()
    
    sys.exit(app.exec_())


if __name__ == '__main__':
    main()
