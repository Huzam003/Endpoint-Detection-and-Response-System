import json
import os
from datetime import datetime
from collections import deque

class AlertLogger:
    """
    Alert logging system with file persistence and in-memory queue.
    Demonstrates: Queue data structure, file I/O, JSON serialization
    """
    
    def __init__(self, log_file=None, max_memory_alerts=100):
        if log_file is None:
            # Default path relative to this script
            current_dir = os.path.dirname(os.path.abspath(__file__))
            self.log_file = os.path.join(os.path.dirname(current_dir), 'data', 'alerts.log')
        else:
            self.log_file = log_file
        self.alert_queue = deque(maxlen=max_memory_alerts)  # Fixed-size queue (DSA: Circular buffer)
        self.alert_count = 0
        
        # Ensure directory exists
        os.makedirs(os.path.dirname(log_file), exist_ok=True)
        
        # Initialize log file if it doesn't exist
        if not os.path.exists(log_file):
            with open(log_file, 'w') as f:
                f.write("# EDR Alert Log\n")
                f.write(f"# Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write("#" + "="*70 + "\n\n")
    
    def log_alert(self, process_info):
        """
        Log a new alert to both file and memory queue.
        Time Complexity: O(1) for queue operations
        """
        timestamp = datetime.now()
        
        alert = {
            'id': self.alert_count,
            'timestamp': timestamp.strftime('%Y-%m-%d %H:%M:%S'),
            'process_name': process_info.get('name', 'Unknown'),
            'pid': process_info.get('pid', 0),
            'parent_pid': process_info.get('parent_pid', 0),
            'risk_score': process_info.get('risk_score', 0),
            'reason': process_info.get('flag_reason', 'Unknown'),
            'path': process_info.get('path', 'N/A')
        }
        
        # Add to memory queue (O(1) operation)
        self.alert_queue.append(alert)
        
        # Write to file (persistent storage)
        self._write_to_file(alert)
        
        self.alert_count += 1
        
        return alert
    
    def _write_to_file(self, alert):
        """Write alert to persistent log file"""
        try:
            with open(self.log_file, 'a') as f:
                f.write(f"[ALERT #{alert['id']}] {alert['timestamp']}\n")
                f.write(f"Process: {alert['process_name']} (PID: {alert['pid']})\n")
                f.write(f"Risk Score: {alert['risk_score']}%\n")
                f.write(f"Reason: {alert['reason']}\n")
                f.write(f"Path: {alert['path']}\n")
                f.write("-" * 70 + "\n\n")
        except Exception as e:
            print(f"Error writing to alert log: {e}")
    
    def get_recent_alerts(self, count=10):
        """
        Get N most recent alerts from memory queue.
        Time Complexity: O(n) where n = min(count, queue_size)
        """
        return list(self.alert_queue)[-count:]
    
    def get_alert_count(self):
        """Get total alert count"""
        return self.alert_count
    
    def export_alerts_json(self, output_file='../data/alerts_export.json'):
        """Export all in-memory alerts to JSON"""
        try:
            with open(output_file, 'w') as f:
                json.dump(list(self.alert_queue), f, indent=2)
            return True
        except Exception as e:
            print(f"Error exporting alerts: {e}")
            return False
    
    def search_alerts(self, keyword):
        """
        Search alerts by keyword in process name or reason.
        Time Complexity: O(n) linear search through queue
        """
        results = []
        keyword_lower = keyword.lower()
        
        for alert in self.alert_queue:
            if (keyword_lower in alert['process_name'].lower() or
                keyword_lower in alert['reason'].lower()):
                results.append(alert)
        
        return results
    
    def get_statistics(self):
        """
        Calculate alert statistics.
        Time Complexity: O(n) single pass through queue
        """
        if not self.alert_queue:
            return {
                'total': 0,
                'critical': 0,
                'high': 0,
                'medium': 0,
                'avg_risk': 0
            }
        
        stats = {
            'total': len(self.alert_queue),
            'critical': 0,
            'high': 0,
            'medium': 0,
            'avg_risk': 0
        }
        
        total_risk = 0
        
        for alert in self.alert_queue:
            risk = alert['risk_score']
            total_risk += risk
            
            if risk >= 70:
                stats['critical'] += 1
            elif risk >= 50:
                stats['high'] += 1
            elif risk >= 30:
                stats['medium'] += 1
        
        stats['avg_risk'] = total_risk // len(self.alert_queue) if self.alert_queue else 0
        
        return stats

# Example usage and testing
if __name__ == "__main__":
    logger = AlertLogger()
    
    # Test alert logging
    test_process = {
        'name': 'malware.exe',
        'pid': 1234,
        'parent_pid': 5678,
        'risk_score': 85,
        'flag_reason': 'Suspicious process chain detected',
        'path': 'C:\\Users\\Test\\malware.exe'
    }
    
    alert = logger.log_alert(test_process)
    print(f"Logged alert #{alert['id']}")
    
    # Get statistics
    stats = logger.get_statistics()
    print(f"\nAlert Statistics:")
    print(f"Total: {stats['total']}")
    print(f"Critical: {stats['critical']}")
    print(f"High: {stats['high']}")
    print(f"Medium: {stats['medium']}")
    print(f"Average Risk: {stats['avg_risk']}%")
    
    # Export to JSON
    if logger.export_alerts_json():
        print("\nAlerts exported to alerts_export.json")