import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"src"))
from ddos_ids.schema import FEATURES_20,LABEL_MAP
from ddos_ids.metrics import metrics

def test_features_unique():
    assert len(FEATURES_20)==20
    assert len(set(FEATURES_20))==20

def test_label_mapping():
    assert LABEL_MAP["UDP-lag"]=="UDPLag"
    assert LABEL_MAP["DrDoS_DNS"]=="DNS"

def test_binary_metrics():
    result=metrics(["BENIGN","Syn","UDP"],["BENIGN","BENIGN","UDP"],labels=["BENIGN","Syn","UDP"])
    assert result["binary_confusion_matrix"]==[[1,0],[1,1]]
