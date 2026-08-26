"""
Hybrid Analyzer - Combines GNN and Slither for High-Precision Detection
"""
import sys
from pathlib import Path

# Add project root to path
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import torch
import json
from typing import Dict, List, Optional
import logging

from models.gnn.model import CalyxGNN
from analysis.static.slither_analyzer import SlitherAnalyzer

logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)


class HybridAnalyzer:
    """Two-stage vulnerability detection: GNN + Slither"""
    
    def __init__(self,
                 gnn_checkpoint: str,
                 gnn_threshold: float = 0.5,
                 slither_timeout: int = 60,
                 skip_slither_on_benign: bool = True):
        self.gnn_threshold = gnn_threshold
        self.skip_slither_on_benign = skip_slither_on_benign
        
        # Load GNN model
        log.info(f"Loading GNN from {gnn_checkpoint}")
        checkpoint = torch.load(gnn_checkpoint, weights_only=False)
        
        self.gnn_model = CalyxGNN(
            node_feature_dim=16,
            edge_feature_dim=8,
            hidden_dim=64,
            dropout=0.3
        )
        self.gnn_model.load_state_dict(checkpoint['model_state_dict'])
        self.gnn_model.eval()
        
        log.info(f"GNN loaded (val F1: {checkpoint.get('val_f1', 'N/A')})")
        
        # Initialize Slither
        self.slither = SlitherAnalyzer(
            use_high_impact_only=True,
            timeout=slither_timeout
        )
        
        log.info("Hybrid analyzer ready")
    
    def analyze_contract(self, 
                        solidity_code: str,
                        contract_name: Optional[str] = None,
                        graph_data: Optional[Dict] = None) -> Dict:
        contract_name = contract_name or 'unknown'
        
        # Stage 1: GNN
        gnn_result = self._run_gnn(graph_data) if graph_data else {
            'is_vulnerable': True,
            'confidence': 0.5,
            'probability': 0.5
        }
        
        log.info(f"GNN: vulnerable={gnn_result['is_vulnerable']}, prob={gnn_result['probability']:.3f}")
        
        # Stage 2: Slither (if needed)
        slither_result = None
        stage = 'gnn_only'
        
        if gnn_result['is_vulnerable'] or not self.skip_slither_on_benign:
            log.info("Running Slither analysis...")
            slither_result = self.slither.analyze_source(solidity_code, contract_name)
            stage = 'gnn+slither'
            
            severity_score = self.slither.get_severity_score(slither_result)
            log.info(f"Slither: {slither_result.get('detector_count', 0)} findings, severity={severity_score:.2f}")
        else:
            log.info("Skipping Slither (GNN: benign)")
            slither_result = {
                'success': True,
                'vulnerabilities': [],
                'detector_count': 0,
                'severity_counts': {},
                'has_findings': False
            }
        
        # Stage 3: Combine
        final_verdict = self._combine_results(gnn_result, slither_result)
        
        return {
            'contract_name': contract_name,
            'gnn_prediction': gnn_result,
            'slither_analysis': slither_result,
            'final_verdict': final_verdict,
            'stage': stage,
            'timestamp': self._get_timestamp()
        }
    
    def _run_gnn(self, graph_data: Dict) -> Dict:
        try:
            node_features = [n['features'] for n in graph_data['nodes']]
            edge_index = graph_data['edge_index']
            
            x = torch.tensor(node_features, dtype=torch.float32)
            edge_idx = torch.tensor(edge_index, dtype=torch.long).t().contiguous()
            batch = torch.zeros(x.size(0), dtype=torch.long)
            
            with torch.no_grad():
                logits = self.gnn_model(x, edge_idx, batch)
                probability = torch.sigmoid(logits).item()
            
            is_vulnerable = probability >= self.gnn_threshold
            confidence = abs(probability - 0.5) * 2
            
            return {
                'is_vulnerable': is_vulnerable,
                'probability': probability,
                'confidence': confidence
            }
        except Exception as e:
            log.error(f"GNN prediction failed: {e}")
            return {
                'is_vulnerable': True,
                'probability': 0.5,
                'confidence': 0.0,
                'error': str(e)
            }
    
    def _combine_results(self, gnn_result: Dict, slither_result: Dict) -> Dict:
        gnn_vuln = gnn_result['is_vulnerable']
        gnn_prob = gnn_result['probability']
        
        slither_vuln = slither_result.get('has_findings', False)
        slither_severity = self.slither.get_severity_score(slither_result)
        slither_high = slither_result.get('severity_counts', {}).get('high', 0)
        
        if not gnn_vuln:
            return {
                'is_vulnerable': False,
                'confidence': 1.0 - gnn_prob,
                'risk_level': 'low',
                'explanation': f'GNN classified as benign (prob={gnn_prob:.3f})',
                'method': 'gnn_screening'
            }
        elif gnn_vuln and slither_vuln:
            risk_level = 'critical' if slither_high > 0 else 'high'
            return {
                'is_vulnerable': True,
                'confidence': min(gnn_prob + slither_severity, 1.0),
                'risk_level': risk_level,
                'explanation': f'GNN detected (prob={gnn_prob:.3f}), confirmed by Slither ({slither_result.get("detector_count", 0)} findings)',
                'method': 'gnn+slither_confirmed',
                'slither_findings': slither_result.get('detector_count', 0)
            }
        else:
            return {
                'is_vulnerable': True,
                'confidence': gnn_prob * 0.7,
                'risk_level': 'medium',
                'explanation': f'GNN detected (prob={gnn_prob:.3f}), but Slither found no known patterns',
                'method': 'gnn_only_unconfirmed',
                'recommendation': 'Manual review recommended'
            }
    
    def _get_timestamp(self) -> str:
        from datetime import datetime
        return datetime.now().isoformat()


if __name__ == "__main__":
    log.info("Testing Hybrid Analyzer...")
    
    test_contract = """
    pragma solidity ^0.8.0;
    
    contract ReentrancyVulnerable {
        mapping(address => uint) balances;
        
        function withdraw(uint amount) public {
            require(balances[msg.sender] >= amount);
            (bool success,) = msg.sender.call{value: amount}("");
            require(success);
            balances[msg.sender] -= amount;
        }
    }
    """
    
    mock_graph = {
        'nodes': [
            {'features': [1.0, 0.0, 0.0, 0.0] + [0.5] * 12},
            {'features': [0.0, 1.0, 0.0, 0.0] + [0.3] * 12},
        ],
        'edges': [],
        'edge_index': [[0, 1], [1, 0]],
        'label': 1
    }
    
    try:
        analyzer = HybridAnalyzer(
            gnn_checkpoint='models/checkpoints/bytecode_model.pt',
            gnn_threshold=0.5
        )
        
        result = analyzer.analyze_contract(
            solidity_code=test_contract,
            contract_name='ReentrancyTest',
            graph_data=mock_graph
        )
        
        print("\n" + "=" * 60)
        print("HYBRID ANALYSIS RESULT")
        print("=" * 60)
        print(f"Contract: {result['contract_name']}")
        print(f"Stage: {result['stage']}")
        print(f"\nGNN Prediction:")
        print(f"  Vulnerable: {result['gnn_prediction']['is_vulnerable']}")
        print(f"  Probability: {result['gnn_prediction']['probability']:.3f}")
        print(f"\nSlither Analysis:")
        print(f"  Vulnerabilities: {result['slither_analysis'].get('detector_count', 0)}")
        print(f"  Severity Score: {analyzer.slither.get_severity_score(result['slither_analysis']):.2f}")
        print(f"\nFinal Verdict:")
        print(f"  Vulnerable: {result['final_verdict']['is_vulnerable']}")
        print(f"  Confidence: {result['final_verdict']['confidence']:.3f}")
        print(f"  Risk Level: {result['final_verdict']['risk_level']}")
        print(f"  Explanation: {result['final_verdict']['explanation']}")
        print("=" * 60)
        
    except Exception as e:
        log.error(f"Test failed: {e}")
        import traceback
        traceback.print_exc()
