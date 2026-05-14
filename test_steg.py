from stegano import lsb
from PIL import Image
import os

# Create a dummy image
img = Image.new('RGB', (100, 100), color=(73, 109, 137))
img.save('test.png')

try:
    # Try to hide data
    secret = lsb.hide('test.png', 'Hello World')
    secret.save('hidden.png')
    print("Hiding successful")
    
    # Try to reveal data
    revealed = lsb.reveal('hidden.png')
    print(f"Revealed: {revealed}")
    
    if revealed == 'Hello World':
        print("TEST PASSED")
    else:
        print("TEST FAILED: Data mismatch")
except Exception as e:
    print(f"TEST FAILED: {str(e)}")
finally:
    if os.path.exists('test.png'): os.remove('test.png')
    if os.path.exists('hidden.png'): os.remove('hidden.png')
