import sys
from rembg import remove
from PIL import Image

def remove_background(input_path, output_path):
    try:
        input_image = Image.open(input_path)
        output_image = remove(input_image)
        output_image.save(output_path)
        print(f"Background removed successfully: {output_path}")
    except Exception as e:
        print(f"Error: {e}")

if __name__ == '__main__':
    remove_background(sys.argv[1], sys.argv[2])
