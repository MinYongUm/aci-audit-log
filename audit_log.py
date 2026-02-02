# ============================================
# ACI Audit Log Tool
# 작성자: 엄민용
# 목적: ACI 설정 변경 이력 조회 및 분석
# ============================================

import requests
import sys
import yaml
from datetime import datetime

# 한글 출력 깨짐 방지 (Windows 환경)
sys.stdout.reconfigure(encoding='utf-8')

# SSL 인증서 경고 메시지 비활성화
requests.packages.urllib3.disable_warnings()


# ============================================
# 설정 파일 로드
# ============================================
def load_config(config_path="config.yaml"):
    """
    config.yaml 파일에서 설정값 로드
    
    Args:
        config_path: 설정 파일 경로
    Returns:
        dict: 설정값 딕셔너리
    """
    with open(config_path, 'r', encoding='utf-8') as f:
        return yaml.safe_load(f)


# ============================================
# API 함수 정의
# ============================================

def login(session, config):
    """
    APIC 로그인 함수
    
    Args:
        session: requests.Session 객체
        config: 설정값 딕셔너리
    Returns:
        bool: 로그인 성공 여부
    """
    apic = config["apic"]["host"]
    auth = {
        "aaaUser": {
            "attributes": {
                "name": config["apic"]["username"],
                "pwd": config["apic"]["password"]
            }
        }
    }
    resp = session.post(f"{apic}/api/aaaLogin.json", json=auth, verify=False)
    return resp.ok


def get_audit_logs(session, config, limit=100):
    """
    Audit Log 조회
    - aaaModLR: 설정 변경 로그 클래스 (고정값)
    
    Args:
        session: 로그인된 세션 객체
        config: 설정값 딕셔너리
        limit: 조회 개수 제한
    Returns:
        list: Audit Log 목록
    """
    apic = config["apic"]["host"]
    query = f"order-by=aaaModLR.created|desc&page-size={limit}"
    resp = session.get(f"{apic}/api/class/aaaModLR.json?{query}", verify=False)
    return resp.json()["imdata"]


def get_session_logs(session, config, limit=50):
    """
    세션 로그 조회 (로그인/로그아웃)
    - aaaSessionLR: 세션 로그 클래스 (고정값)
    
    Args:
        session: 로그인된 세션 객체
        config: 설정값 딕셔너리
        limit: 조회 개수 제한
    Returns:
        list: 세션 로그 목록
    """
    apic = config["apic"]["host"]
    query = f"order-by=aaaSessionLR.created|desc&page-size={limit}"
    resp = session.get(f"{apic}/api/class/aaaSessionLR.json?{query}", verify=False)
    return resp.json()["imdata"]


# ============================================
# 분석 함수 정의
# ============================================

def parse_audit_log(log):
    """
    Audit Log 정보 파싱
    
    Args:
        log: Audit Log 데이터
    Returns:
        dict: 파싱된 로그 정보
    """
    attr = log["aaaModLR"]["attributes"]
    
    return {
        "timestamp": attr.get("created", ""),
        "user": attr.get("user", "unknown"),
        "action": attr.get("ind", "unknown"),  # creation, modification, deletion
        "affected_object": attr.get("affected", ""),
        "description": attr.get("descr", ""),
        "dn": attr.get("dn", "")
    }


def parse_session_log(log):
    """
    세션 로그 정보 파싱
    
    Args:
        log: 세션 로그 데이터
    Returns:
        dict: 파싱된 로그 정보
    """
    attr = log["aaaSessionLR"]["attributes"]
    
    return {
        "timestamp": attr.get("created", ""),
        "user": attr.get("user", "unknown"),
        "action": attr.get("ind", "unknown"),  # login, logout
        "source_ip": attr.get("srcIp", ""),
        "description": attr.get("descr", "")
    }


def get_audit_summary(logs):
    """
    Audit Log 요약 통계
    
    Args:
        logs: Audit Log 목록
    Returns:
        dict: 요약 통계
    """
    action_count = {"creation": 0, "modification": 0, "deletion": 0}
    user_count = {}
    
    for log in logs:
        info = parse_audit_log(log)
        action = info["action"]
        user = info["user"]
        
        # 액션별 카운트
        if action in action_count:
            action_count[action] += 1
        
        # 사용자별 카운트
        user_count[user] = user_count.get(user, 0) + 1
    
    return {
        "total": len(logs),
        "by_action": action_count,
        "by_user": user_count
    }


def filter_logs_by_user(logs, username):
    """
    특정 사용자의 로그만 필터링
    
    Args:
        logs: Audit Log 목록
        username: 필터링할 사용자명
    Returns:
        list: 필터링된 로그 목록
    """
    filtered = []
    for log in logs:
        info = parse_audit_log(log)
        if info["user"].lower() == username.lower():
            filtered.append(log)
    return filtered


def filter_logs_by_action(logs, action):
    """
    특정 액션의 로그만 필터링
    
    Args:
        logs: Audit Log 목록
        action: 필터링할 액션 (creation, modification, deletion)
    Returns:
        list: 필터링된 로그 목록
    """
    filtered = []
    for log in logs:
        info = parse_audit_log(log)
        if info["action"].lower() == action.lower():
            filtered.append(log)
    return filtered


# ============================================
# 출력 함수 정의
# ============================================

def print_audit_summary(summary):
    """
    Audit Log 요약 출력
    
    Args:
        summary: 요약 통계 딕셔너리
    """
    print("=" * 70)
    print("ACI Audit Log Analyzer")
    print("=" * 70)
    print(f"\nTotal Changes: {summary['total']}")
    
    print("\n[Changes by Action]")
    print("-" * 70)
    for action, count in summary["by_action"].items():
        print(f"  {action:<15} : {count}")
    
    print("\n[Changes by User]")
    print("-" * 70)
    for user, count in sorted(summary["by_user"].items(), key=lambda x: x[1], reverse=True):
        print(f"  {user:<20} : {count}")


def print_audit_logs(logs, title="Recent Changes", limit=20):
    """
    Audit Log 목록 출력
    
    Args:
        logs: Audit Log 목록
        title: 출력 제목
        limit: 출력 개수 제한
    """
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)
    
    if not logs:
        print("\nNo audit logs found.")
        return
    
    print(f"\n{'Timestamp':<22} {'User':<15} {'Action':<12} {'Object':<40}")
    print("-" * 70)
    
    for log in logs[:limit]:
        info = parse_audit_log(log)
        # 타임스탬프 간소화
        timestamp = info["timestamp"][:19] if len(info["timestamp"]) > 19 else info["timestamp"]
        # 객체 이름 간소화
        affected = info["affected_object"]
        if len(affected) > 38:
            affected = "..." + affected[-35:]
        
        print(f"{timestamp:<22} {info['user']:<15} {info['action']:<12} {affected:<40}")
    
    if len(logs) > limit:
        print(f"\n... and {len(logs) - limit} more changes")


def print_session_logs(logs, title="Recent Sessions", limit=20):
    """
    세션 로그 목록 출력
    
    Args:
        logs: 세션 로그 목록
        title: 출력 제목
        limit: 출력 개수 제한
    """
    print("\n" + "=" * 70)
    print(title)
    print("=" * 70)
    
    if not logs:
        print("\nNo session logs found.")
        return
    
    print(f"\n{'Timestamp':<22} {'User':<15} {'Action':<10} {'Source IP':<15}")
    print("-" * 70)
    
    for log in logs[:limit]:
        info = parse_session_log(log)
        timestamp = info["timestamp"][:19] if len(info["timestamp"]) > 19 else info["timestamp"]
        
        print(f"{timestamp:<22} {info['user']:<15} {info['action']:<10} {info['source_ip']:<15}")
    
    if len(logs) > limit:
        print(f"\n... and {len(logs) - limit} more sessions")


def print_deletion_alert(logs):
    """
    삭제 작업 경고 출력
    
    Args:
        logs: Audit Log 목록
    """
    deletions = filter_logs_by_action(logs, "deletion")
    
    if deletions:
        print("\n" + "=" * 70)
        print("⚠️  DELETION ALERT")
        print("=" * 70)
        print(f"\nTotal Deletions: {len(deletions)}")
        print("\n[Recent Deletions]")
        print("-" * 70)
        
        for log in deletions[:10]:
            info = parse_audit_log(log)
            timestamp = info["timestamp"][:19]
            print(f"  {timestamp} | {info['user']:<12} | {info['affected_object'][:45]}")


# ============================================
# 메인 실행부
# ============================================
if __name__ == "__main__":
    # 설정 파일 로드
    config = load_config()
    
    # 세션 생성
    session = requests.Session()
    
    # 로그인 시도
    if login(session, config):
        print("Login Success\n")
        
        # 1. Audit Log 조회
        audit_logs = get_audit_logs(session, config, limit=100)
        
        # 2. 요약 출력
        summary = get_audit_summary(audit_logs)
        print_audit_summary(summary)
        
        # 3. 최근 변경 이력 출력
        print_audit_logs(audit_logs)
        
        # 4. 삭제 작업 경고
        print_deletion_alert(audit_logs)
        
        # 5. 세션 로그 조회
        session_logs = get_session_logs(session, config, limit=30)
        print_session_logs(session_logs)
        
    else:
        print("Login Failed")