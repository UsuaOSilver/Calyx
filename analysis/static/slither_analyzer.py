"""
Slither Static Analysis Wrapper for Calyx
Provides structured vulnerability detection using Slither
"""
import json
import subprocess
import tempfile
from pathlib import Path
from typing import Dict, List, Optional
import logging

logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)


class SlitherAnalyzer:
    """
    Wrapper for Slither static analysis tool
    
    Detects vulnerabilities in Solidity contracts using Slither's
    extensive detector suite (90+ detectors)
    """
    
    # High-confidence detectors for production use
    HIGH_IMPACT_DETECTORS = [
        'reentrancy-eth',
        'reentrancy-no-eth',
        'unprotected-upgrade',
        'suicidal',
        'arbitrary-send-eth',
        'controlled-delegatecall',
        'unchecked-transfer',
        'weak-prng',
        'shadowing-state',
        'uninitialized-state',
        'uninitialized-storage',
    ]
    
    MEDIUM_IMPACT_DETECTORS = [
        'incorrect-equality',
        'locked-ether',
        'shadowing-abstract',
        'timestamp',
        'assembly',
        'low-level-calls',
        'naming-convention',
        'pragma',
        'solc-version',
    ]
    
    def __init__(self, 
                 use_high_impact_only: bool = False,
                 timeout: int = 60):
        """
        Initialize Slither analyzer
        
        Args:
            use_high_impact_only: Only run high-impact detectors
            timeout: Timeout for analysis in seconds
        """
        self.use_high_impact_only = use_high_impact_only
        self.timeout = timeout
        
        # Verify Slither is installed
        try:
            subprocess.run(['slither', '--version'], 
                          capture_output=True, 
                          check=True,
                          timeout=5)
        except (subprocess.CalledProcessError, FileNotFoundError) as e:
            log.error("Slither not found. Install: pip install slither-analyzer")
            raise RuntimeError("Slither not installed") from e
    
    def analyze_source(self, 
                      solidity_code: str,
                      contract_name: Optional[str] = None) -> Dict:
        """
        Analyze Solidity source code
        
        Args:
            solidity_code: Raw Solidity source code
            contract_name: Optional contract name for context
            
        Returns:
            {
                'vulnerabilities': [...],
                'detector_count': int,
                'severity_counts': {...},
                'success': bool,
                'error': str (if failed)
            }
        """
        # Create temporary file for analysis
        with tempfile.NamedTemporaryFile(mode='w', 
                                        suffix='.sol',
                                        delete=False) as f:
            f.write(solidity_code)
            temp_path = f.name
        
        try:
            result = self._run_slither(temp_path)
            result['contract_name'] = contract_name or 'unknown'
            return result
        finally:
            # Cleanup
            Path(temp_path).unlink(missing_ok=True)
    
    def analyze_file(self, filepath: str) -> Dict:
        """
        Analyze a Solidity file
        
        Args:
            filepath: Path to .sol file
            
        Returns:
            Analysis results dict
        """
        if not Path(filepath).exists():
            return {
                'success': False,
                'error': f'File not found: {filepath}',
                'vulnerabilities': []
            }
        
        return self._run_slither(filepath)
    
    def _run_slither(self, filepath: str) -> Dict:
        """
        Run Slither on a file and parse results
        
        Args:
            filepath: Path to Solidity file
            
        Returns:
            Parsed vulnerability results
        """
        # Build Slither command
        cmd = ['slither', filepath, '--json', '-']
        
        # Add detector filters if needed
        if self.use_high_impact_only:
            detector_list = ','.join(self.HIGH_IMPACT_DETECTORS)
            cmd.extend(['--detect', detector_list])
        
        try:
            # Run Slither
            result = subprocess.run(
                cmd,
                capture_output=True,
                timeout=self.timeout,
                text=True
            )
            
            # Parse JSON output
            if result.stdout:
                try:
                    data = json.loads(result.stdout)
                    return self._parse_results(data)
                except json.JSONDecodeError:
                    log.warning(f"Failed to parse Slither JSON output")
                    return self._parse_text_output(result.stdout)
            
            # No output - likely compilation error
            return {
                'success': False,
                'error': result.stderr or 'Compilation failed',
                'vulnerabilities': []
            }
            
        except subprocess.TimeoutExpired:
            log.warning(f"Slither analysis timeout after {self.timeout}s")
            return {
                'success': False,
                'error': f'Analysis timeout ({self.timeout}s)',
                'vulnerabilities': []
            }
        except Exception as e:
            log.error(f"Slither execution error: {e}")
            return {
                'success': False,
                'error': str(e),
                'vulnerabilities': []
            }
    
    def _parse_results(self, data: Dict) -> Dict:
        """
        Parse Slither JSON output into structured format
        
        Args:
            data: Raw Slither JSON output
            
        Returns:
            Structured vulnerability data
        """
        vulnerabilities = []
        severity_counts = {'high': 0, 'medium': 0, 'low': 0, 'info': 0}
        
        # Extract detector results
        if 'results' in data and 'detectors' in data['results']:
            for detector in data['results']['detectors']:
                vuln = {
                    'type': detector.get('check', 'unknown'),
                    'impact': detector.get('impact', 'unknown').lower(),
                    'confidence': detector.get('confidence', 'unknown').lower(),
                    'description': detector.get('description', ''),
                    'locations': []
                }
                
                # Extract source locations
                if 'elements' in detector:
                    for elem in detector['elements']:
                        if 'source_mapping' in elem:
                            sm = elem['source_mapping']
                            vuln['locations'].append({
                                'file': sm.get('filename_short', ''),
                                'lines': sm.get('lines', []),
                            })
                
                vulnerabilities.append(vuln)
                
                # Count by severity
                impact = vuln['impact']
                if impact in severity_counts:
                    severity_counts[impact] += 1
        
        return {
            'success': True,
            'vulnerabilities': vulnerabilities,
            'detector_count': len(vulnerabilities),
            'severity_counts': severity_counts,
            'high_severity': severity_counts['high'] > 0,
            'has_findings': len(vulnerabilities) > 0
        }
    
    def _parse_text_output(self, text: str) -> Dict:
        """
        Fallback parser for text output when JSON fails
        
        Args:
            text: Raw text output
            
        Returns:
            Basic vulnerability structure
        """
        # Simple heuristic: count detector mentions
        vulnerabilities = []
        
        for line in text.split('\n'):
            if any(detector in line.lower() for detector in 
                   ['reentrancy', 'delegatecall', 'suicide', 'unprotected']):
                vulnerabilities.append({
                    'type': 'unknown',
                    'impact': 'unknown',
                    'description': line.strip()
                })
        
        return {
            'success': True,
            'vulnerabilities': vulnerabilities,
            'detector_count': len(vulnerabilities),
            'severity_counts': {},
            'has_findings': len(vulnerabilities) > 0
        }
    
    def get_severity_score(self, results: Dict) -> float:
        """
        Calculate severity score from results
        
        Args:
            results: Slither analysis results
            
        Returns:
            Score 0.0-1.0 (higher = more severe)
        """
        if not results.get('success') or not results.get('has_findings'):
            return 0.0
        
        counts = results.get('severity_counts', {})
        
        # Weighted severity scoring
        score = (
            counts.get('high', 0) * 1.0 +
            counts.get('medium', 0) * 0.5 +
            counts.get('low', 0) * 0.2 +
            counts.get('info', 0) * 0.05
        )
        
        # Normalize (cap at 10 findings)
        return min(score / 10.0, 1.0)


if __name__ == "__main__":
    # Test with simple vulnerable contract
    test_contract = """
    pragma solidity ^0.8.0;
    
    contract Vulnerable {
        mapping(address => uint) balances;
        
        function withdraw(uint amount) public {
            require(balances[msg.sender] >= amount);
            (bool success,) = msg.sender.call{value: amount}("");
            require(success);
            balances[msg.sender] -= amount;  // Reentrancy vulnerability
        }
    }
    """
    
    analyzer = SlitherAnalyzer()
    results = analyzer.analyze_source(test_contract, "Vulnerable")
    
    print("=" * 60)
    print("SLITHER TEST ANALYSIS")
    print("=" * 60)
    print(f"Success: {results['success']}")
    print(f"Vulnerabilities found: {results.get('detector_count', 0)}")
    print(f"Severity counts: {results.get('severity_counts', {})}")
    print(f"Severity score: {analyzer.get_severity_score(results):.2f}")
    
    if results.get('vulnerabilities'):
        print("\nDetected vulnerabilities:")
        for v in results['vulnerabilities'][:3]:
            print(f"  - {v['type']} (impact: {v['impact']})")
    print("=" * 60)